"""Browser pairing ``ha-pairing/2`` (B1, Hub docs/home-assistant/BROWSER_PAIRING_B1.md).

The config flow generates the Ed25519 key, proves possession with a signed
``pairing/start`` and opens ``verification_uri_complete`` so the customer can
approve once in My Home. It then polls ``pairing/result`` with the same key at
the server's interval (RFC 8628 style, ``rate_limited`` = ``slow_down``) until
the session is approved, denied or expired. An approved session is an
installation that speaks ``ha-home-model/2`` with the same key.

Nothing here needs Home Assistant. The customer may only narrow the proposal;
an approved selection that is not a subset of what was proposed is refused.
"""
from __future__ import annotations

import asyncio
import re
import time
import uuid
from typing import Awaitable, Callable, Iterable

from . import protocol_v2 as v2
from .client import (
    ENVELOPE_STATUSES,
    NOT_ROUTED_STATUSES,
    Transport,
    TransportError,
    new_state,
)
from .policy import Candidate, Scope, in_scope, security_opt_in, server_supported
from .protocol import (
    CODES,
    Fault,
    decode,
    digest,
    encode,
    exact,
    integer,
    text,
)
from .signing import Signer

PROTOCOL_B1 = "ha-pairing/2"
ROUTES_B1 = {"start": "/api/home-assistant/v2/connector/pairing/start",
             "result": "/api/home-assistant/v2/connector/pairing/result"}
ACTIONS_B1 = {"start": "pairing.start", "result": "pairing.result"}
BODY_LIMITS = {"start": 32768, "result": 2048}
RESPONSE_LIMIT = 131072
MAX_PROPOSAL = 100
WINDOW = 300
MAX_INTERVAL = 60
LINK_PATH = "/my-home/link"
USER_CODE = re.compile(r"[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}")
RESPONSE_KEYS = {"protocol", "request_id", "installation_id", "generation", "selection_revision",
                 "selection_hash", "server_sequence", "server_issued_at", "status", "code", "data"}


def fingerprint(key_id: str) -> str:
    """First 16 characters of key_id as ``xxxx xxxx xxxx xxxx`` (My Home shows the same)."""
    digest(key_id)
    return " ".join(key_id[i:i + 4] for i in range(0, 16, 4))


def display_label(value) -> str | None:
    """A name or area name that may be shown to the customer, else None."""
    return value if isinstance(value, str) and v2.label_ok(value) else None


def approved_summary(approved: dict) -> dict:
    """What the local owner checks before finishing: account, home and count.

    A home label that is not plain display text (control or bidirectional
    characters, addresses) is never shown as if it were trusted.
    """
    return {"account": approved["account_label"],
            "home": display_label(approved["home_label"]),
            "count": len(approved["selection"])}


def build_proposal(candidates: Iterable[Candidate], scope: Scope, area_names: dict[str, str],
                   home_label_hint: str | None) -> dict:
    """The entities offered for approval (the customer can only narrow them)."""
    opt_in = security_opt_in(scope)
    chosen = sorted((c for c in candidates if in_scope(c, scope) and server_supported(c, v2.PROTOCOL_V2)),
                    key=lambda c: c.entity_id)
    if not chosen:
        raise Fault("empty_selection")
    if len(chosen) > MAX_PROPOSAL:
        raise Fault("payload_too_large")
    v2.selection([{"entity_id": c.entity_id, "domain": c.domain, "device_class": c.device_class}
                  for c in chosen], opt_in)  # Same rules as the claim selection.
    entities = [{"entity_id": c.entity_id, "domain": c.domain, "device_class": c.device_class,
                 "name": display_label(c.name),
                 "area_name": display_label(area_names.get(c.area_id or ""))}
                for c in chosen]
    return {"home_label_hint": display_label(home_label_hint), "security_opt_in": opt_in,
            "entities": entities}


def validate_request(action: str, value: dict) -> None:
    exact(value, {"protocol", "request_id", "key_id", "sequence", "issued_at", "expires_at",
                  "action", "payload"})
    if value["protocol"] != PROTOCOL_B1 or value["action"] != ACTIONS_B1[action]:
        raise Fault("unsupported_protocol")
    v2.uuid(value["request_id"])
    digest(value["key_id"])
    integer(value["sequence"], 1)
    integer(value["issued_at"], 1)
    integer(value["expires_at"], value["issued_at"] + 1, value["issued_at"] + WINDOW)
    payload = value["payload"]
    if action == "start":
        exact(payload, {"public_key", "connector", "policy_hash", "proposal"})
        v2.connector(payload["connector"])
        digest(payload["policy_hash"])
        proposal = exact(payload["proposal"], {"home_label_hint", "security_opt_in", "entities"})
        if proposal["home_label_hint"] is not None and not v2.label_ok(proposal["home_label_hint"]):
            raise Fault("payload_invalid")
        items = proposal["entities"]
        if not isinstance(items, list) or not 1 <= len(items) <= MAX_PROPOSAL:
            raise Fault("payload_invalid")
        for item in items:
            exact(item, {"entity_id", "domain", "device_class", "name", "area_name"})
            for key in ("name", "area_name"):
                if item[key] is not None and not v2.label_ok(item[key]):
                    raise Fault("payload_invalid")
        selection = v2.selection([{k: i[k] for k in ("entity_id", "domain", "device_class")}
                                  for i in items], proposal["security_opt_in"])
        if [i["entity_id"] for i in selection] != [i["entity_id"] for i in items]:
            raise Fault("payload_invalid")  # Sent sorted by entity_id.
    else:
        exact(payload, {"session_id"})
        v2.uuid(payload["session_id"])


def validate_response(action: str, value: dict, request: dict, server_url: str,
                      proposal: dict | None) -> dict:
    exact(value, RESPONSE_KEYS)
    if value["protocol"] != PROTOCOL_B1:
        raise Fault("unsupported_protocol")
    issued = integer(value["server_issued_at"], 1)
    if (value["status"] not in ("ok", "pending", "denied", "error")
            or not isinstance(value["code"], str) or value["code"] not in CODES):
        raise Fault("payload_invalid")
    data = value["data"]
    if value["status"] in ("denied", "error"):
        if any(value[k] is not None for k in ("installation_id", "generation", "selection_revision",
                                              "selection_hash", "server_sequence")):
            raise Fault("payload_invalid")
        if value["code"] == "rate_limited" and data is not None:
            exact(data, {"interval"})
            interval = integer(data["interval"], 1, MAX_INTERVAL)
            raise Fault("rate_limited", server_issued_at=issued, data={"interval": interval})
        if data is not None:
            raise Fault("payload_invalid")
        raise Fault(value["code"], server_issued_at=issued)
    if value["request_id"] != request["request_id"] or not isinstance(data, dict):
        raise Fault("conflict")
    if action == "start" or data.get("state") == "pending":
        if any(value[k] is not None for k in ("installation_id", "generation", "selection_revision",
                                              "selection_hash", "server_sequence")):
            raise Fault("payload_invalid")
    if action == "start":
        if value["status"] != "ok":
            raise Fault("payload_invalid")
        exact(data, {"session_id", "user_code", "verification_uri", "verification_uri_complete",
                     "expires_in", "expires_at", "interval"})
        v2.uuid(data["session_id"])
        if not isinstance(data["user_code"], str) or not USER_CODE.fullmatch(data["user_code"]):
            raise Fault("payload_invalid")
        # The approval page lives on the same brand host this integration paired with.
        if (data["verification_uri"] != server_url + LINK_PATH
                or data["verification_uri_complete"]
                != data["verification_uri"] + "?user_code=" + data["user_code"]):
            raise Fault("payload_invalid")
        integer(data["expires_in"], 1, 600)
        integer(data["expires_at"], issued + 1, issued + 600)
        integer(data["interval"], 1, MAX_INTERVAL)
        return value
    state = data.get("state")
    if state == "pending":
        if value["status"] != "pending":
            raise Fault("payload_invalid")
        exact(data, {"state", "interval", "expires_at"})
        integer(data["interval"], 1, MAX_INTERVAL)
        integer(data["expires_at"], 1)
        return value
    if state != "approved" or value["status"] != "ok":
        raise Fault("payload_invalid")
    exact(data, {"state", "installation_id", "generation", "selection_revision", "selection_hash",
                 "selection", "security_opt_in", "home_label", "account_label", "server_sequence"})
    v2.uuid(data["installation_id"])
    integer(data["generation"], 1, 2147483647)
    integer(data["server_sequence"], 0)
    if data["selection_revision"] != 1 or type(data["security_opt_in"]) is not bool:
        raise Fault("payload_invalid")
    for key in ("installation_id", "generation", "selection_revision", "selection_hash",
                "server_sequence"):
        if value[key] != data[key]:
            raise Fault("conflict")
    selection = v2.selection(data["selection"], data["security_opt_in"])
    if selection != data["selection"] or digest(data["selection_hash"]) != v2.selection_hash(
            selection, data["security_opt_in"]):
        raise Fault("conflict")
    if proposal is not None:
        offered = {i["entity_id"]: (i["domain"], i["device_class"]) for i in proposal["entities"]}
        if (data["security_opt_in"] != proposal["security_opt_in"]
                or any(offered.get(i["entity_id"]) != (i["domain"], i["device_class"])
                       for i in selection)):
            raise Fault("conflict")  # The customer can narrow, never widen.
    if not re.fullmatch(r"HelpDraft account [a-f0-9]{12}", str(data["account_label"])):
        raise Fault("payload_invalid")
    text(data["home_label"], 128, 512)
    return value


class BrowserPairing:
    """One browser pairing attempt (flow-scoped; nothing is stored until approval)."""

    def __init__(self, server_url: str, transport: Transport, *, connector: dict,
                 policy_hash: str, proposal: dict, signer: Signer | None = None,
                 wall: Callable[[], float] = time.time) -> None:
        self.server_url = server_url
        self.transport = transport
        self.connector = v2.connector(connector)
        self.policy_hash = digest(policy_hash)
        self.proposal = proposal
        self.signer = signer or Signer.generate()
        self.wall = wall
        self.sequence = 0  # Strictly increasing per key across start and result.
        self.clock_offset = 0
        self.session: dict | None = None
        self.interval = 5
        self.approved: dict | None = None

    def now(self) -> int:
        return int(self.wall()) + self.clock_offset

    async def _send(self, action: str, payload: dict, timeout: float) -> dict:
        self.sequence += 1
        issued = self.now()
        body = {"protocol": PROTOCOL_B1, "request_id": str(uuid.uuid4()),
                "key_id": self.signer.key_id, "sequence": self.sequence, "issued_at": issued,
                "expires_at": issued + 60, "action": ACTIONS_B1[action], "payload": payload}
        validate_request(action, body)
        raw = encode(body, limit=BODY_LIMITS[action])
        route = ROUTES_B1[action]
        headers = self.signer.headers(route, issued, self.signer.nonce(), raw)
        status, reply, *_ = await self.transport.post(self.server_url + route, headers, raw, timeout)
        if status in NOT_ROUTED_STATUSES:
            raise Fault("setup_unavailable", http_status=status)
        if status not in ENVELOPE_STATUSES:
            raise Fault("dependency_unavailable", http_status=status)
        try:
            decoded = decode(reply, limit=RESPONSE_LIMIT)
        except Fault:
            # An ingress page without an envelope (A2 ceilings): PHP never ran.
            raise Fault("rate_limited" if status == 429 else "dependency_unavailable",
                        http_status=status) from None
        issued_at = decoded.get("server_issued_at")
        if type(issued_at) is int and abs(issued_at - int(self.wall())) <= 86400:
            self.clock_offset = issued_at - int(self.wall()) if abs(issued_at - int(self.wall())) >= 2 else 0
        return validate_response(action, decoded, body, self.server_url,
                                 self.proposal if action == "result" else None)

    async def start(self, *, timeout: float) -> dict:
        """Prove possession and open a session. A lost reply is recovered by
        calling start again (new request_id, higher sequence)."""
        payload = {"public_key": self.signer.public_key, "connector": self.connector,
                   "policy_hash": self.policy_hash, "proposal": self.proposal}
        reply = await self._send("start", payload, timeout)
        self.session = reply["data"]
        self.interval = reply["data"]["interval"]
        return reply["data"]

    async def result_once(self, *, timeout: float) -> dict | None:
        """One poll. Returns the approved data, or None while pending."""
        if self.session is None:
            raise Fault("conflict")
        try:
            reply = await self._send("result", {"session_id": self.session["session_id"]}, timeout)
        except Fault as fault:
            if fault.code == "rate_limited":
                # slow_down: the server's interval, or +5 s for an ingress page without one.
                self.interval = fault.data.get("interval") or min(MAX_INTERVAL, self.interval + 5)
            raise
        data = reply["data"]
        if data["state"] == "pending":
            self.interval = max(self.interval, data["interval"])
            # Rev. 3: a decided session stays pending until the home is active, with
            # expires_at = decided_at + 24 h. Keep the key and keep polling until then.
            self.session["expires_at"] = max(self.session["expires_at"], data["expires_at"])
            return None
        self.approved = data
        return data

    async def wait_for_decision(self, *, timeout: float,
                                sleep: Callable[[float], Awaitable[None]] = asyncio.sleep) -> dict:
        """Poll at the server interval until approved; raises Fault denied/expired."""
        if self.session is None:
            raise Fault("conflict")
        failures = 0
        while True:
            await sleep(self.interval)
            # Absolute, on the server clock: the latest pending expires_at plus a short grace.
            if self.now() > self.session["expires_at"] + 30:
                raise Fault("expired")
            try:
                approved = await self.result_once(timeout=timeout)
                failures = 0
            except TransportError:
                failures += 1
                await sleep(min(MAX_INTERVAL, 2 ** failures))
                continue
            except Fault as fault:
                if fault.code == "rate_limited":
                    continue
                if fault.code == "dependency_unavailable" and failures < 6:
                    failures += 1
                    continue
                raise
            if approved is not None:
                return approved

    def connector_state(self, server_url: str) -> dict:
        """Local state for the approved installation (ha-home-model/2, same key)."""
        data = self.approved
        if data is None:
            raise Fault("conflict")
        state = new_state(server_url, data["selection"], self.signer, protocol=v2.PROTOCOL_V2,
                          security_opt_in=data["security_opt_in"])
        if state["selection_hash"] != data["selection_hash"]:
            raise Fault("conflict")
        state.update(installation_id=data["installation_id"], generation=data["generation"],
                     server_sequence=data["server_sequence"], pairing_state="locally_confirmed",
                     paired_at=int(self.wall()), clock_offset=self.clock_offset,
                     pairing_method="browser")
        return state

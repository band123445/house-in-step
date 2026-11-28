"""Outbound-only signed connector client with a request journal.

Speaks ha-home-model/2 (default for new pairings) or the frozen P1
``ha-read-only/1`` (fallback, and installations paired before v2). The state's
``protocol`` key selects the wire; one installation generation speaks exactly
one protocol.

Sequence rules come from the server (HomeRepository::consumeNonce):
``last_server_sequence`` must equal the server high-water mark and
``sequence`` must be greater. Every successful reply returns that mark as
``server_sequence``. An error reply means the server rolled back and consumed
nothing.

Lost replies are reconciled by resending the exact original bytes: the server
answers from its receipt lane (claims: with the original challenge) if it had
accepted the request, or ``expired`` if it had not. A stale local high-water
mark is corrected from v2's ``sequence_conflict`` (which carries the server
mark), or for P1 by ``resync`` with side-effect-free ``transport.status``
probes guided by ``conflict`` (too low) and ``rollback_conflict`` (too high).
"""
from __future__ import annotations

import time
import uuid
from typing import Any, Awaitable, Callable, Protocol

from . import protocol as p1
from . import protocol_v2 as v2
from .light_settings import RGB_CAPABILITY
from .const import RETRY_AFTER_MAX, RETRY_AFTER_MIN
from .protocol import (
    ACTIONS,
    PROTOCOL,
    Fault,
    b64,
    decode,
    encode,
    pairing_code,
    unb64,
)
from .protocol_v2 import PROTOCOL_V2
from .signing import Signer

# Statuses the server uses for connector envelopes (HomeConnectorController::handle).
ENVELOPE_STATUSES = frozenset({200, 400, 403, 409, 410, 413, 429, 503})
NOT_ROUTED_STATUSES = frozenset({401, 404, 405})
FRONT_LIMIT_STATUSES = frozenset({413, 429})  # Nginx ceilings in front of the connector (A2).
RETRY_AFTER_STATUSES = frozenset({429, 503})
MAX_CLOCK_OFFSET = 86400
PROTOCOLS = (PROTOCOL, PROTOCOL_V2)


class TransportError(Exception):
    """The request may or may not have reached the server (outcome unknown)."""


class Transport(Protocol):
    async def post(self, url: str, headers: dict[str, str], body: bytes,
                   timeout: float) -> tuple[int, bytes] | tuple[int, bytes, float | None]:
        """(status, body) or (status, body, Retry-After seconds or None)."""
        ...


def normalized_selection(protocol: str, selected: list[dict], security_opt_in: bool) -> list[dict]:
    if protocol == PROTOCOL_V2:
        return v2.selection(selected, security_opt_in)
    if protocol == PROTOCOL and not security_opt_in:
        return p1.selection(selected)
    raise Fault("unsupported_protocol")


def selection_digest(protocol: str, selected: list[dict], security_opt_in: bool) -> str:
    if protocol == PROTOCOL_V2:
        return v2.selection_hash(selected, security_opt_in)
    return p1.selection_hash(selected)


def new_state(server_url: str, selected: list[dict], signer: Signer | None = None, *,
              protocol: str = PROTOCOL_V2, security_opt_in: bool = False) -> dict:
    """Fresh local state for one pairing attempt (nothing is sent yet)."""
    signer = signer or Signer.generate()
    chosen = normalized_selection(protocol, selected, security_opt_in)
    return {
        "version": 1,
        "protocol": protocol,
        "server_url": server_url,
        "private_key": signer.private_for_storage(),
        "key_id": signer.key_id,
        "instance_id": str(uuid.uuid4()),
        "installation_id": None,
        "generation": 0,
        "selection_revision": 1,
        "selection": chosen,
        "security_opt_in": security_opt_in,
        "selection_hash": selection_digest(protocol, chosen, security_opt_in),
        "server_sequence": 0,
        "pairing_state": "pending",
        "paired_at": None,
        "customer_deadline": None,
        "revocation_reason": None,
        "last_operation_id": None,
        "pending": None,
        "clock_offset": 0,
    }


class ConnectorClient:
    def __init__(self, state: dict, transport: Transport, *,
                 wall: Callable[[], float] = time.time,
                 on_change: Callable[[bool], None] | None = None,
                 policy_hash: str | None = None,
                 connector: dict | None = None,
                 control: Callable[[], dict] | None = None,
                 manual_priority: Callable[[], Awaitable[dict]] | None = None) -> None:
        self.state = state
        state.setdefault("protocol", PROTOCOL)  # Entries paired before v2 speak P1.
        state.setdefault("security_opt_in", False)
        if state["protocol"] not in PROTOCOLS:
            raise Fault("setup_unavailable")
        self.transport = transport
        self.wall = wall
        self.signer = Signer.from_stored(state["private_key"])
        if self.signer.key_id != state["key_id"]:
            raise Fault("setup_unavailable")
        if self.v2:
            p1.digest(policy_hash)
            v2.connector(connector)
        self.policy_hash = policy_hash
        self.connector = connector
        self._on_change = on_change or (lambda important: None)
        self.stopped = False
        self.capabilities_refused = False  # The server is not 2.1 (fallback report in use).
        self.control = control  # wire 2.1.1: the live T1 mask for status (None: not sent).
        self.control_refused = False  # The server is not 2.1.1 (no mask until reload).
        self.control_sent: str | None = None  # Mask of the last accepted status (None: none).
        self.light_settings_sent: list | None = None
        self.manual_priority = manual_priority
        self.manual_priority_refused = False

    # -- helpers -----------------------------------------------------------
    @property
    def protocol(self) -> str:
        return self.state["protocol"]

    @property
    def v2(self) -> bool:
        return self.state["protocol"] == PROTOCOL_V2

    @property
    def selected(self) -> list[dict]:
        return self.state["selection"]

    @property
    def routes(self) -> dict[str, str]:
        return v2.ROUTES_V2 if self.v2 else p1.ROUTES

    def stop(self) -> None:
        """Local kill switch: no request is started after this point."""
        self.stopped = True

    def now(self) -> int:
        return int(self.wall()) + int(self.state.get("clock_offset") or 0)

    def _observe_clock(self, server_issued_at: Any) -> None:
        if type(server_issued_at) is not int or server_issued_at < 1:
            return
        offset = server_issued_at - int(self.wall())
        if abs(offset) <= MAX_CLOCK_OFFSET:
            self.state["clock_offset"] = offset if abs(offset) >= 2 else 0

    def _validate_request(self, route: str, body: dict) -> None:
        if self.v2:
            v2.validate_request(route, body, self.selected, self.state["security_opt_in"])
        else:
            p1.validate_request(route, body, self.selected)

    def _validate_response(self, route: str, value: dict, body: dict) -> dict:
        if self.v2:
            return v2.validate_response(route, value, body)
        return p1.validate_response(route, value, body)

    def _limit(self, route: str) -> int:
        if self.v2:
            return v2.BODY_LIMITS.get(route, v2.LIMITS["other_body_bytes"])
        return p1.MAX_BODY

    def _build(self, route: str, payload: dict, *, last_server_sequence: int | None = None) -> dict:
        last = self.state["server_sequence"] if last_server_sequence is None else last_server_sequence
        issued = self.now()
        body = {"protocol": self.protocol, "request_id": str(uuid.uuid4()),
                "installation_id": self.state["installation_id"],
                "generation": self.state["generation"], "key_id": self.signer.key_id,
                "sequence": last + 1, "issued_at": issued, "expires_at": issued + 30,
                "selection_revision": self.state["selection_revision"],
                "selection_hash": self.state["selection_hash"], "action": ACTIONS[route],
                "last_server_sequence": last, "payload": payload}
        if self.v2:
            body["policy_hash"] = self.policy_hash
        self._validate_request(route, body)
        raw = encode(body, limit=self._limit(route))
        return {"route": route, "body": body, "raw": b64(raw), "nonce": self.signer.nonce()}

    # -- delivery ----------------------------------------------------------
    async def send(self, route: str, payload: dict, *, timeout: float,
                   last_server_sequence: int | None = None, withdrawal: bool = False,
                   persist_pending: Callable[[], Awaitable[None]] | None = None) -> dict:
        if self.stopped and not withdrawal:
            raise Fault("revoked")
        if self.state["pending"] is not None:
            raise Fault("conflict")  # The caller must reconcile the journal first.
        pending = self._build(route, payload, last_server_sequence=last_server_sequence)
        self.state["pending"] = pending
        if persist_pending is not None:
            try:
                await persist_pending()
            except Exception as error:
                self.drop_pending()
                raise TransportError from error
        else:
            self._on_change(False)
        return await self._deliver(pending, timeout)

    async def reconcile(self, *, timeout: float) -> dict | None:
        """Resend the exact pending bytes once. Returns the reply, or None if
        the server never accepted the request (it is then dropped)."""
        pending = self.state["pending"]
        if pending is None:
            return None
        if self.stopped:
            raise Fault("revoked")
        try:
            return await self._deliver(pending, timeout)
        except Fault as fault:
            if fault.code == "expired" and fault.server_issued_at is not None:
                return None  # No receipt exists: the original request was not consumed.
            raise

    def drop_pending(self) -> None:
        self.state["pending"] = None
        self.state.pop("discovery_selection", None)
        self._on_change(False)

    async def _deliver(self, pending: dict, timeout: float) -> dict:
        route, body = pending["route"], pending["body"]
        raw = unb64(pending["raw"], None)
        if encode(body, limit=self._limit(route)) != raw:
            raise Fault("conflict")
        headers = self.signer.headers(self.routes[route], body["issued_at"], pending["nonce"], raw)
        url = self.state["server_url"] + self.routes[route]
        status, reply, *extra = await self.transport.post(url, headers, raw, timeout)
        try:
            return self._accept(route, body, status, reply)
        except Fault as fault:
            retry_after = extra[0] if extra else None
            if (status in RETRY_AFTER_STATUSES and isinstance(retry_after, (int, float))
                    and not isinstance(retry_after, bool)):
                fault.retry_after = min(RETRY_AFTER_MAX, max(RETRY_AFTER_MIN, float(retry_after)))
            raise

    def _accept(self, route: str, body: dict, status: int, reply: bytes) -> dict:
        discovery = body["payload"].get("discovery")
        discovery_ack = route == "status" and isinstance(discovery, dict) and "approval_id" in discovery
        if status in NOT_ROUTED_STATUSES:
            if discovery_ack:
                raise Fault("dependency_unavailable", http_status=503)
            # Refused in front of the connector (ingress auth, unknown route): not processed.
            self.state["pending"] = None
            self._on_change(False)
            raise Fault("setup_unavailable", http_status=status)
        if status not in ENVELOPE_STATUSES:
            raise Fault("dependency_unavailable", http_status=status)  # Outcome unknown.
        try:
            decoded = (decode(reply, limit=v2.RESPONSE_LIMIT, depth=v2.RESPONSE_DEPTH) if self.v2
                       else decode(reply, limit=p1.MAX_BODY))
        except Fault:
            if status in FRONT_LIMIT_STATUSES and not discovery_ack:
                # Ingress body or rate ceiling without an envelope: PHP never ran.
                self.state["pending"] = None
                self._on_change(False)
                raise Fault("rate_limited" if status == 429 else "dependency_unavailable",
                            http_status=status) from None
            raise Fault("dependency_unavailable", http_status=status) from None
        self._observe_clock(decoded.get("server_issued_at"))
        try:
            result = self._validate_response(route, decoded, body)
        except Fault as fault:
            if fault.server_issued_at is not None:
                # An ACK can have committed locally before owner finalization failed.
                if discovery_ack and fault.code in ("dependency_unavailable", "rollback_conflict",
                        "home_current_authorization_unavailable", "setup_unavailable", "rate_limited"):
                    raise
                self.state["pending"] = None
                self.state.pop("discovery_selection", None)
                if fault.code == "sequence_conflict":
                    self._adopt_mark(fault.data["server_sequence"])
                if fault.code == "revoked":
                    self.state["revocation_reason"] = fault.data.get("reason", "unknown")
                self._on_change(fault.code in ("sequence_conflict", "revoked"))
            raise
        if result["server_sequence"] < self.state["server_sequence"]:
            raise Fault("rollback_conflict")
        if discovery_ack:
            staged = self.state.get("discovery_selection")
            if (result.get("receipt") or not isinstance(staged, list)
                    or v2.selection_hash(staged, self.state["security_opt_in"]) != discovery["selection_hash"]):
                raise Fault("conflict")  # Keep the signed ACK for exact recovery.
            self.state["selection"] = staged
            self.state["selection_revision"] = result["data"]["discovery"]["selection_revision"]
            self.state["selection_hash"] = discovery["selection_hash"]
            self.state.pop("discovery_selection")
            self.control_sent = None
            self.light_settings_sent = None
        self.state["server_sequence"] = result["server_sequence"]
        self.state["pending"] = None
        if route == "claim":
            self.state["installation_id"] = result["installation_id"]
            self.state["generation"] = result["generation"]
            self.state["pairing_state"] = "claimed"
        elif route == "confirm":  # A receipt also means the server accepted it.
            self.state["pairing_state"] = "locally_confirmed"
            if not result.get("receipt"):
                self.state["customer_deadline"] = result["data"]["expires_at"]
        self._on_change(route in ("claim", "confirm") or discovery_ack)
        return result

    def _adopt_mark(self, mark: int) -> None:
        """v2 sequence_conflict: the server tells its verified high-water mark."""
        if mark < self.state["server_sequence"]:
            raise Fault("rollback_conflict")  # The server went backwards: never follow it.
        self.state["server_sequence"] = mark

    # -- operations ----------------------------------------------------------
    async def claim(self, code: str, *, timeout: float) -> dict:
        if (self.state["installation_id"] is not None or self.state["generation"] != 0
                or self.state["server_sequence"] != 0 or self.state["pairing_state"] != "pending"):
            raise Fault("conflict")
        payload = {"pairing_code": pairing_code(code), "public_key": self.signer.public_key,
                   "selection": normalized_selection(self.protocol, self.selected,
                                                     self.state["security_opt_in"])}
        if self.v2:
            payload["security_opt_in"] = self.state["security_opt_in"]
            payload["connector"] = self.connector
        result = await self._with_capability_fallback(
            lambda: self.send("claim", dict(payload, **({"connector": self.connector}
                                                        if self.v2 else {})), timeout=timeout))
        return result["data"]

    async def retry_claim(self, *, timeout: float) -> dict | None:
        """B3: resend a claim whose reply was lost; the server returns the
        original challenge. None if the claim never reached the server."""
        pending = self.state["pending"]
        if pending is None or pending["route"] != "claim":
            raise Fault("conflict")
        result = await self.reconcile(timeout=timeout)
        return None if result is None else result["data"]

    async def confirm(self, challenge_id: str, challenge_nonce: str, *, timeout: float) -> dict:
        if self.state["pairing_state"] != "claimed":
            raise Fault("conflict")
        result = await self.send("confirm", {"challenge_id": challenge_id,
                                             "challenge_nonce": challenge_nonce,
                                             "consent": True}, timeout=timeout)
        return result["data"]

    async def poll(self, *, timeout: float, offer_live: bool = False,
                   live: list[list[int | str]] | None = None) -> dict:
        payload = {"connector_instance_id": self.state["instance_id"],
                   "last_operation_id": self.state["last_operation_id"]}
        if offer_live:
            payload["live"] = live
        return await self.send("poll", payload, timeout=timeout)

    async def inventory(self, operation_id: str, lease_id: str, snapshot: dict, *,
                        timeout: float) -> dict:
        return await self.send("inventory", {"operation_id": operation_id,
                                             "lease_id": lease_id, "snapshot": snapshot},
                               timeout=timeout)

    async def status(self, operation_id: str | None, connector_state: str, *, timeout: float,
                     last_server_sequence: int | None = None) -> dict:
        payload = {"operation_id": operation_id, "connector_state": connector_state}
        if not self.v2:
            if connector_state not in p1.CONNECTOR_STATES:
                connector_state = "idle" if connector_state == "awaiting_confirmation" else "conflict"
                payload["connector_state"] = connector_state
            return await self.send("status", payload, timeout=timeout,
                                   last_server_sequence=last_server_sequence)

        manual = await self.current_manual_priority()

        def send(**extra) -> Awaitable[dict]:
            if manual is not None and self.manual_priority_available():
                extra["manual_priority"] = manual
            return self.send("status", dict(payload, connector=self.connector, **extra),
                             timeout=timeout, last_server_sequence=last_server_sequence)

        while (control := self.current_control()) is not None:
            try:
                result = await send(control=control)
                self.control_sent = control["t1"]
                self.light_settings_sent = control.get("lights")
                return result
            except Fault as fault:
                if fault.code != "payload_invalid" or fault.server_issued_at is None:
                    raise
            if manual is not None and self._omit_manual_priority_capability():
                manual = None
                continue  # Keep T1/light capabilities when an older Hub lacks this report.
            if "lights" in control and self._omit_rgb_capability():
                continue  # Keep the live mask when the server predates light settings.
            self.control_refused = True  # The server predates the mask.
        result = await self._with_capability_fallback(lambda: send())
        self.control_sent = None
        self.light_settings_sent = None
        return result

    async def report_discovery(self, candidates: list[dict], *, timeout: float) -> dict:
        payload = {"operation_id": None, "connector_state": "idle", "connector": self.connector,
                   "discovery": {"candidates": candidates}}
        control = self.current_control()
        if control is not None:
            payload["control"] = control
        return await self.send("status", payload, timeout=timeout)

    async def sync_guardian(self, guardian_payload: dict, *, timeout: float) -> dict:
        payload = {"operation_id": None, "connector_state": "idle", "connector": self.connector,
                   "guardian": guardian_payload}
        control = self.current_control()
        if control is not None:
            payload["control"] = control
        return await self.send("status", payload, timeout=timeout)

    async def acknowledge_discovery(self, approval_id: str, additions: list[dict], *, timeout: float,
                                    persist: Callable[[], Awaitable[None]]) -> dict:
        if self.state["pending"] is not None:
            raise Fault("conflict")
        opt_in = self.state["security_opt_in"]
        staged = v2.selection(self.selected + additions, opt_in)
        digest = v2.selection_hash(staged, opt_in)
        self.state["discovery_selection"] = staged
        return await self.send("status", {"operation_id": None, "connector_state": "idle",
                                          "connector": self.connector,
                                          "discovery": {"approval_id": approval_id,
                                                        "selection_hash": digest}},
                               timeout=timeout, persist_pending=persist)

    def current_control(self) -> dict | None:
        """wire 2.1.1 ``control`` for a status, or None (not capable, refused, unreadable)."""
        if (self.control is None or self.control_refused
                or "control.t1" not in self.connector["capabilities"]):
            return None
        try:
            value = self.control()
            if RGB_CAPABILITY not in self.connector["capabilities"]:
                value = {key: item for key, item in value.items() if key != "lights"}
            return v2.status_control(value, self.selected, self.state["security_opt_in"])
        except Exception:  # noqa: BLE001 - a hint only: a status is never lost to it
            return None

    def manual_priority_available(self) -> bool:
        from .managed_execution import CAPABILITY
        return (self.v2 and self.manual_priority is not None and not self.manual_priority_refused
                and CAPABILITY in self.connector["capabilities"])

    async def current_manual_priority(self) -> dict | None:
        if not self.manual_priority_available():
            return None
        from .managed_execution import STATUS_SCHEMA, digest, status_valid
        try:
            return status_valid(await self.manual_priority(), len(self.selected))
        except Exception:
            return {"schema": STATUS_SCHEMA, "state": "review_required", "coverage_sha256": digest([]),
                    "protected_count": 0, "unprotected_count": 0, "holds": []}

    def _omit_manual_priority_capability(self) -> bool:
        from .managed_execution import CAPABILITY
        capabilities = self.connector["capabilities"]
        if CAPABILITY not in capabilities:
            return False
        self.connector = dict(self.connector, capabilities=[cap for cap in capabilities if cap != CAPABILITY])
        self.manual_priority_refused = True
        self.capabilities_refused = True
        return True

    def _omit_rgb_capability(self) -> bool:
        capabilities = self.connector["capabilities"]
        if RGB_CAPABILITY not in capabilities:
            return False
        self.connector = dict(self.connector, capabilities=[cap for cap in capabilities if cap != RGB_CAPABILITY])
        self.capabilities_refused = True
        return True

    async def _with_capability_fallback(self, request: Callable[[], Awaitable[dict]]) -> dict:
        """Retry an older server with progressively fewer optional capabilities."""
        while True:
            try:
                return await request()
            except Fault as fault:
                if fault.code != "payload_invalid" or fault.server_issued_at is None or not self.v2:
                    raise
                capabilities = self.connector["capabilities"]
                if capabilities == v2.CAPABILITIES:
                    raise
            if not self._omit_manual_priority_capability() and not self._omit_rgb_capability():
                self.connector = dict(self.connector, capabilities=list(v2.CAPABILITIES))
                self.capabilities_refused = True

    async def receipt(self, receipt: dict, *, timeout: float) -> dict:
        """2.1 ``command.receipt``: the outcome of one leased command."""
        if not self.v2:
            raise Fault("unsupported_protocol")
        return await self.send("receipt", receipt, timeout=timeout)

    async def disconnect(self, *, timeout: float) -> dict:
        """Signed local-owner withdrawal; the only request allowed after stop()."""
        if self.state["pending"] is not None:
            self.drop_pending()
        return await self.send("disconnect", {"reason": "local_owner_withdrawal"},
                               timeout=timeout, withdrawal=True)

    async def resync(self, *, timeout: float, max_probes: int,
                     pause: Callable[[], Awaitable[None]] | None = None) -> int:
        """P1 only: find the server high-water mark; returns the number of probes."""
        if self.v2:
            raise Fault("unsupported_protocol")  # v2 tells the mark in sequence_conflict.
        if self.state["pending"] is not None:
            raise Fault("conflict")
        low, high = self.state["server_sequence"], None
        step, candidate = 1, low
        for probe in range(1, max_probes + 1):
            try:
                await self.status(None, "idle", timeout=timeout, last_server_sequence=candidate)
                return probe
            except Fault as fault:
                if fault.code == "conflict" and fault.server_issued_at is not None:
                    low = candidate + 1
                elif fault.code == "rollback_conflict" and fault.server_issued_at is not None:
                    high = candidate - 1
                else:
                    raise
            if high is not None and high < low:
                break
            if high is None:
                candidate = low + step - 1
                step *= 2
            else:
                candidate = (low + high) // 2
            if pause is not None:
                await pause()
        raise Fault("conflict")


P1Client = ConnectorClient  # Name used by entries and tests from the P1-only version.

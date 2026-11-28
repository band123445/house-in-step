"""ha-home-model/2 wire rules (Hub docs/home-assistant/HOME_MODEL_PROTOCOL_V2.md).

The allow-lists come from ``home_model_policy.v2.json``, a byte-identical copy
of Hub ``contracts/home-assistant-home-model-policy.v2.json`` (a test compares
them). The server enforces exactly that document; this module mirrors it so
that the integration never sends what the server would refuse, and never more.
Signing, nonces and the high-water mark are unchanged from P1.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from datetime import datetime
from pathlib import Path
from typing import Callable

from .light_settings import KELVIN_BOUNDS, RGB_CAPABILITY
from .protocol import (
    INT_MAX,
    UNIT_VALUES,
    Fault,
    exact,
    digest,
    encode,
    identifier,
    integer,
    pairing_code,
    text,
    unb64,
)

PROTOCOL_V2 = "ha-home-model/2"
POLICY = json.loads(Path(__file__).with_name("home_model_policy.v2.json").read_text("utf-8"))
LIMITS = POLICY["limits"]
ROUTE_PREFIX_V2 = "/api/home-assistant/v2/connector/"
# ha-home-model/2.1 (Stage 3): additions on the same routes and envelope; a
# byte-identical copy of Hub contracts/home-assistant-home-model-policy.v2.1.json.
POLICY_21 = json.loads(Path(__file__).with_name("home_model_policy.v2.1.json").read_text("utf-8"))
ROUTES_V2 = {name: ROUTE_PREFIX_V2 + name
             for name in ("claim", "confirm", "poll", "inventory", "status", "disconnect", "receipt")}
BODY_LIMITS = {"claim": LIMITS["claim_body_bytes"], "inventory": LIMITS["inventory_body_bytes"],
               "receipt": POLICY_21["limits"]["receipt_body_bytes"]}
RESPONSE_LIMIT = LIMITS["claim_body_bytes"]
# A leased config.* command nests a rendered automation inside the poll envelope
# (data.command.payload.rendered.conditions[i].conditions[j].weekday[k] is level 10).
RESPONSE_DEPTH = 16  # A sealed execution.source adds nesting to trigger branches.
CAPABILITIES = ["inventory.read"]  # What a 2.0 server accepts (the fallback report).
CAPABILITIES_21 = frozenset(POLICY_21["capabilities"])
# wire 2.1.1: domains a live T1 mask may mark executable (the domains of the T1 services).
LIVE_DOMAINS = frozenset(service.split(".", 1)[0] for service in POLICY_21["t1_services"])
UUID_ANY = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
HEX64 = re.compile(r"[a-f0-9]{64}")
PATTERNS = {key: re.compile(value) for key, value in POLICY["patterns"].items()}
PRIVACY = [re.compile(POLICY["privacy_text_rejections"][key]) for key in ("mac", "ipv4", "ipv6", "url")]
FORBIDDEN_CODE_POINTS = [tuple(r) for r in POLICY["privacy_text_rejections"].get(
    "forbidden_code_points", [[0, 31], [127, 127]])]
CONNECTOR_STATES = frozenset(POLICY["connector_states"])
REVOCATION_REASONS = frozenset(POLICY["revocation_reasons"])
RECEIPT_STATES = frozenset({"accepted", "awaiting_confirmation", "completed", "conflict", "disabled",
                            "expired", "idle", "locally_confirmed", "offline", "partial",
                            "paused_scope", "pending", "reading", "revoked"})
SNAPSHOT_KEYS = ("protocol", "installation_id", "generation", "selection_revision", "selection_hash",
                 "operation_id", "observed_at", "policy_hash", "connector", "config", "floors",
                 "areas", "labels", "devices", "entities")
ENTITY_KEYS = ("entity_id", "domain", "device_class", "device_id", "area_id", "labels", "state",
               "status", "attributes", "last_changed", "last_updated")
TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.][0-9]{1,9})?Z")
UUID_V2 = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}")


def matches(key: str, value) -> bool:
    return isinstance(value, str) and PATTERNS[key].fullmatch(value) is not None


def private_ok(value: str) -> bool:
    """HomeModelPolicy::privateText: no forbidden code point (C0, DEL, C1,
    bidirectional controls), MAC, IP or URL."""
    if any(lo <= ord(c) <= hi for c in value for lo, hi in FORBIDDEN_CODE_POINTS):
        return False
    return not any(p.search(value) for p in PRIVACY)


def text_ok(value, chars: int, bytes_limit: int) -> bool:
    if not isinstance(value, str) or value == "" or len(value) > chars:
        return False
    try:
        if len(value.encode("utf-8", "strict")) > bytes_limit:
            return False
    except UnicodeError:
        return False
    return private_ok(value)


def label_ok(value) -> bool:
    return text_ok(value, LIMITS["label_chars"], LIMITS["label_bytes"])


def server_supported(domain: str, device_class) -> bool:
    rule = POLICY["domains"].get(domain)
    return rule is not None and device_class in rule["device_classes"]


def security_category(domain: str, device_class) -> str | None:
    for item in POLICY["security_categories"]:
        if item["domain"] == domain and (item["device_class"] is None or item["device_class"] == device_class):
            return item["category"]
    return None


def selection(value, security_opt_in: bool) -> list[dict]:
    if not isinstance(value, list) or not 1 <= len(value) <= LIMITS["max_entities"]:
        raise Fault("payload_invalid")
    if type(security_opt_in) is not bool:
        raise Fault("payload_invalid")
    result, seen = [], set()
    for item in value:
        exact(item, {"entity_id", "domain", "device_class"})
        entity = item["entity_id"]
        if (not isinstance(entity, str) or len(entity) > 255 or not matches("entity_id", entity)
                or entity in seen or item["domain"] != entity.split(".", 1)[0]
                or (item["device_class"] is not None and not isinstance(item["device_class"], str))):
            raise Fault("payload_invalid")
        if not server_supported(item["domain"], item["device_class"]):
            raise Fault("unsupported_entity")
        if not security_opt_in and security_category(item["domain"], item["device_class"]):
            raise Fault("unsupported_entity")
        seen.add(entity)
        result.append({"device_class": item["device_class"], "domain": item["domain"],
                       "entity_id": entity})
    return sorted(result, key=lambda item: item["entity_id"])


def selection_hash(value, security_opt_in: bool) -> str:
    return hashlib.sha256(encode({"entities": selection(value, security_opt_in),
                                  "protocol": PROTOCOL_V2,
                                  "security_opt_in": security_opt_in})).hexdigest()


def control_mask(selected, security_opt_in: bool, live_t1: Callable[[str], bool]) -> str:
    """wire 2.1.1 status ``control.t1``: one '0'/'1' per normalized selected entity
    (entity_id order); '1' only in a T1 domain and when ``live_t1`` says so now."""
    return "".join("1" if item["domain"] in LIVE_DOMAINS and live_t1(item["entity_id"]) else "0"
                   for item in selection(selected, security_opt_in))


def status_control(value, selected, security_opt_in: bool) -> dict:
    """The server's check of a status ``control`` block (§10b)."""
    has_lights = isinstance(value, dict) and "lights" in value
    exact(value, {"t1", "lights"} if has_lights else {"t1"})
    mask, chosen = value["t1"], selection(selected, security_opt_in)
    if (not isinstance(mask, str) or not re.fullmatch(r"[01]{1,500}", mask) or len(mask) != len(chosen)
            or any(bit == "1" and item["domain"] not in LIVE_DOMAINS for bit, item in zip(mask, chosen))):
        raise Fault("payload_invalid")
    if has_lights:
        records = value["lights"]
        if not isinstance(records, list) or len(records) > len(chosen):
            raise Fault("payload_invalid")
        previous = -1
        for row in records:
            if not isinstance(row, list) or len(row) not in (2, 4):
                raise Fault("payload_invalid")
            index, flags = row[:2]
            if (type(index) is not int or not previous < index < len(chosen)
                    or mask[index] != "1" or chosen[index]["domain"] != "light"
                    or type(flags) is not int or flags not in (0, 1, 3)):
                raise Fault("payload_invalid")
            if len(row) == 4:
                low, high = row[2:]
                if (not flags or type(low) is not int or type(high) is not int
                        or not KELVIN_BOUNDS[0] <= low <= high <= KELVIN_BOUNDS[1]):
                    raise Fault("payload_invalid")
            previous = index
    return value


def connector(value) -> dict:
    exact(value, {"integration_version", "ha_version", "install_type", "capabilities"})
    if (not matches("integration_version", value["integration_version"])
            or len(value["integration_version"]) > 14
            or not matches("ha_version", value["ha_version"]) or len(value["ha_version"]) > 32
            or value["install_type"] not in POLICY["connector"]["install_types"]
            or not capabilities_ok(value["capabilities"])):
        raise Fault("payload_invalid")
    return value


def capabilities_ok(value) -> bool:
    """2.1: a sorted unique subset of the 2.1 capabilities, always with inventory.read."""
    return (isinstance(value, list) and all(isinstance(c, str) and c in CAPABILITIES_21 for c in value)
            and value == sorted(set(value)) and "inventory.read" in value)


def command_uuid(value) -> str:
    """Identifiers of 2.1 commands and leases (any lowercase UUID, as the wire contract)."""
    if not isinstance(value, str) or not UUID_ANY.fullmatch(value):
        raise Fault("payload_invalid")
    return value


def uuid(value, nullable=False):
    identifier(value, nullable)
    if value is not None and not UUID_V2.fullmatch(value):
        raise Fault("payload_invalid")
    return value


# -- requests ----------------------------------------------------------------
DISCOVERY_MAX_CANDIDATES = 48
SELECTION_REVISION_MAX = 2_147_483_647


def validate_discovery_request(value):
    if not isinstance(value, dict):
        raise Fault("payload_invalid")
    if "candidates" not in value:
        exact(value, {"approval_id", "selection_hash"})
        uuid(value["approval_id"])
        digest(value["selection_hash"])
        return
    exact(value, {"candidates"})
    candidates = value["candidates"]
    if not isinstance(candidates, list) or len(candidates) > DISCOVERY_MAX_CANDIDATES:
        raise Fault("payload_invalid")
    entities = []
    for item in candidates:
        exact(item, {"entity_id", "domain", "device_class", "name", "area_name"})
        if any(item[key] is not None and not label_ok(item[key]) for key in ("name", "area_name")):
            raise Fault("payload_invalid")
        entities.append({key: item[key] for key in ("entity_id", "domain", "device_class")})
    if entities and selection(entities, False) != entities:
        raise Fault("payload_invalid")


def live_states_for(item) -> list[str]:
    """Only ordinary, discrete states are eligible for the foreground display."""
    if item["domain"] in ("sensor", "binary_sensor") or security_category(
            item["domain"], item["device_class"]) is not None:
        return []
    states = POLICY["domains"][item["domain"]]["states"]
    return states + ["unknown", "unavailable"] if isinstance(states, list) else []


def validate_live_states(value, selected):
    if value is None:
        return
    if not isinstance(value, list) or len(value) > len(selected):
        raise Fault("payload_invalid")
    previous = -1
    for row in value:
        if not isinstance(row, list) or len(row) != 2:
            raise Fault("payload_invalid")
        index, state = row
        if (type(index) is not int or not previous < index < len(selected)
                or state not in live_states_for(selected[index])):
            raise Fault("payload_invalid")
        previous = index


def validate_request(route, value, selected, security_opt_in):
    exact(value, {"protocol", "request_id", "installation_id", "generation", "key_id", "sequence",
                  "issued_at", "expires_at", "selection_revision", "selection_hash", "action",
                  "last_server_sequence", "policy_hash", "payload"})
    from .protocol import ACTIONS
    if value["protocol"] != PROTOCOL_V2 or route not in ACTIONS or value["action"] != ACTIONS[route]:
        raise Fault("unsupported_protocol")
    uuid(value["request_id"])
    digest(value["key_id"])
    digest(value["policy_hash"])
    integer(value["sequence"], 1)
    integer(value["last_server_sequence"], 0)
    integer(value["issued_at"], 1)
    integer(value["expires_at"], value["issued_at"] + 1, value["issued_at"] + 30)
    integer(value["selection_revision"], 1, SELECTION_REVISION_MAX)
    if value["selection_hash"] != selection_hash(selected, security_opt_in):
        raise Fault("conflict")
    payload = value["payload"]
    if route == "claim":
        if (value["installation_id"] is not None or type(value["generation"]) is not int
                or value["generation"] != 0 or value["last_server_sequence"] != 0
                or value["selection_revision"] != 1):
            raise Fault("payload_invalid")
        exact(payload, {"pairing_code", "public_key", "selection", "security_opt_in", "connector"})
        if payload["selection"] != selection(selected, security_opt_in):
            raise Fault("conflict")
        if payload["security_opt_in"] is not security_opt_in:
            raise Fault("conflict")
        pairing_code(payload["pairing_code"])
        unb64(payload["public_key"], 32)
        connector(payload["connector"])
        return
    uuid(value["installation_id"])
    integer(value["generation"], 1, INT_MAX)
    if route == "confirm":
        exact(payload, {"challenge_id", "challenge_nonce", "consent"})
        uuid(payload["challenge_id"])
        if payload["consent"] is not True:
            raise Fault("payload_invalid")
        unb64(payload["challenge_nonce"], 32)
    elif route == "poll":
        optional = {"live"} if isinstance(payload, dict) and "live" in payload else set()
        exact(payload, {"connector_instance_id", "last_operation_id"} | optional)
        uuid(payload["connector_instance_id"])
        uuid(payload["last_operation_id"], nullable=True)
        if optional:
            validate_live_states(payload["live"], selected)
    elif route == "inventory":
        exact(payload, {"operation_id", "lease_id", "snapshot"})
        uuid(payload["operation_id"])
        uuid(payload["lease_id"])
        snapshot = payload["snapshot"]
        validate_snapshot(snapshot, selected, security_opt_in)
        for key in ("installation_id", "generation", "selection_revision", "selection_hash",
                    "policy_hash"):
            if snapshot[key] != value[key]:
                raise Fault("conflict")
        if snapshot["operation_id"] != payload["operation_id"]:
            raise Fault("conflict")
    elif route == "status":
        control = "control" in payload
        fields = {"operation_id", "connector_state", "connector"}
        if isinstance(payload, dict):
            fields.update(payload.keys() & {"control", "discovery", "guardian", "manual_priority"})
        exact(payload, fields)
        uuid(payload["operation_id"], nullable=True)
        if payload["connector_state"] not in CONNECTOR_STATES:
            raise Fault("payload_invalid")
        connector(payload["connector"])
        if control:
            capabilities = payload["connector"]["capabilities"]
            normalized = status_control(payload["control"], selected, security_opt_in)
            if "control.t1" not in capabilities or "lights" in normalized and RGB_CAPABILITY not in capabilities:
                raise Fault("payload_invalid")
        if "manual_priority" in payload:
            from .managed_execution import CAPABILITY, status_valid, InvalidExecution
            if CAPABILITY not in payload["connector"]["capabilities"]:
                raise Fault("payload_invalid")
            try:
                status_valid(payload["manual_priority"], len(selection(selected, security_opt_in)))
            except InvalidExecution as err:
                raise Fault("payload_invalid") from err
        if "discovery" in payload:
            if payload["connector_state"] != "idle" or payload["operation_id"] is not None:
                raise Fault("payload_invalid")
            validate_discovery_request(payload["discovery"])
    elif route == "disconnect":
        exact(payload, {"reason"})
        if payload["reason"] != "local_owner_withdrawal":
            raise Fault("payload_invalid")
    elif route == "receipt":
        receipt_payload(payload)


COMMAND_ACTIONS = ("control.t1", "config.apply", "config.rollback", "config.remove")
CONFIG_KINDS = ("automation", "scene")
OBJECT_ID = re.compile(r"helpdraft_[0-9a-f]{32}")
VALIDATION_PATH = re.compile(r"[A-Za-z0-9_.\[\]-]{0,200}")
VALIDATION_CODE = re.compile(r"[a-z][a-z0-9_]{0,39}")
RECEIPT_KEYS = {"operation_id", "command_id", "lease_id", "payload_sha256", "result", "code",
                "executed_at", "state_before", "state_after", "config", "validation"}
RECORD_STATE = re.compile(r"[a-z0-9_.-]{1,64}")


def receipt_payload(payload) -> dict:
    """command.receipt payload (wire v2.1 receipt_request_payload): entity records for
    control.t1, the object and Home Assistant's validation messages for config.*."""
    exact(payload, RECEIPT_KEYS)
    for key in ("operation_id", "command_id", "lease_id"):
        command_uuid(payload[key])
    if not isinstance(payload["payload_sha256"], str) or not HEX64.fullmatch(payload["payload_sha256"]):
        raise Fault("payload_invalid")
    result, code = payload["result"], payload["code"]
    if (result not in ("executed", "refused", "failed", "conflict", "expired")
            or code not in POLICY_21["receipt_result_codes"][result]):
        raise Fault("payload_invalid")
    executed_at = payload["executed_at"]
    if executed_at is not None:
        integer(executed_at, 1)
    if result == "executed" and executed_at is None:
        raise Fault("payload_invalid")
    config = payload["config"]
    if config is not None:
        exact(config, {"object_id", "kind", "version_after", "entity_id"})
        version, entity = config["version_after"], config["entity_id"]
        if (config["kind"] not in CONFIG_KINDS or not isinstance(config["object_id"], str)
                or not OBJECT_ID.fullmatch(config["object_id"])
                or (version is not None and (not isinstance(version, str) or not HEX64.fullmatch(version)))
                or (entity is not None and (not isinstance(entity, str)
                                            or not re.fullmatch(r"(automation|scene)\.[a-z0-9_]{1,200}", entity)
                                            or entity.split(".", 1)[0] != config["kind"]))
                or payload["state_before"] != [] or payload["state_after"] != []):
            raise Fault("payload_invalid")
    attributes = POLICY_21["receipt_attributes"]
    for key in ("state_before", "state_after"):
        records = payload[key]
        if not isinstance(records, list) or len(records) > POLICY_21["limits"]["max_state_records"]:
            raise Fault("payload_invalid")
        for record in records:
            exact(record, {"entity_id", "state", "attributes"})
            spec = (attributes.get(record["entity_id"].split(".", 1)[0])
                    if isinstance(record["entity_id"], str) else None)
            if (spec is None or not PATTERNS["entity_id"].fullmatch(record["entity_id"])
                    or not isinstance(record["state"], str) or not RECORD_STATE.fullmatch(record["state"])
                    or not isinstance(record["attributes"], dict)):
                raise Fault("payload_invalid")
            for name, value in record["attributes"].items():
                rule = spec.get(name)
                if rule is None or (type(value) is not bool if rule == "bool" else (
                        type(value) is not int or not rule[0] <= value <= rule[1])):
                    raise Fault("payload_invalid")
    validation = payload["validation"]
    if (not isinstance(validation, list) or len(validation) > POLICY_21["limits"]["max_validation"]
            or (validation and config is None)):
        raise Fault("payload_invalid")
    for item in validation:
        exact(item, {"path", "code", "message"})
        if (not isinstance(item["path"], str) or not VALIDATION_PATH.fullmatch(item["path"])
                or not isinstance(item["code"], str) or not VALIDATION_CODE.fullmatch(item["code"])
                or not isinstance(item["message"], str)
                or len(item["message"]) > POLICY_21["limits"]["validation_message_chars"]
                or not private_ok(item["message"])):
            raise Fault("payload_invalid")
    return payload


def control_command(data, state, server_issued_at) -> tuple[dict, dict, int]:
    """A leased command (wire v2.1 poll_command / poll_lease): control.t1 (tier T1)
    or, from S3.3b, config.apply / config.rollback / config.remove (tier T1 or T2).

    Checks the envelope fields only; the executor decides about the payload.
    Returns (command, lease, seconds left to start it), judged on the server
    clock of the poll response (expires_at - server_issued_at).
    """
    lease = exact(data["lease"], {"lease_id", "operation_id", "command_id", "generation",
                                  "issued_at", "expires_at"})
    command = exact(data["command"], {"operation_id", "command_id", "action", "tier",
                                      "sharing_level", "issued_at", "expires_at", "generation",
                                      "selection_revision", "selection_hash", "payload",
                                      "payload_sha256"})
    for key in ("operation_id", "command_id"):
        command_uuid(command[key])
        if lease[key] != command[key]:
            raise Fault("forbidden")
    command_uuid(lease["lease_id"])
    if (command["action"] not in COMMAND_ACTIONS or command["tier"] not in ("T1", "T2")
            or (command["action"] == "control.t1" and command["tier"] != "T1")
            or command["sharing_level"] not in POLICY_21["sharing_levels"]
            or not isinstance(command["payload"], dict)
            or not isinstance(command["payload_sha256"], str)
            or not HEX64.fullmatch(command["payload_sha256"])):
        raise Fault("payload_invalid")
    if (command["generation"] != state["generation"] or lease["generation"] != state["generation"]
            or command["selection_revision"] != state["selection_revision"]
            or command["selection_hash"] != state["selection_hash"]):
        raise Fault("conflict")
    integer(server_issued_at, 1)
    for item in (lease, command):
        integer(item["issued_at"], 1)
        integer(item["expires_at"], item["issued_at"] + 1)
    if lease["expires_at"] - lease["issued_at"] > POLICY_21["limits"]["lease_seconds"]:
        raise Fault("payload_invalid")
    remaining = min(lease["expires_at"], command["expires_at"]) - server_issued_at
    return command, lease, min(remaining, POLICY_21["limits"]["lease_seconds"])


# -- responses ---------------------------------------------------------------
def validate_response(route, value, request):
    exact(value, {"protocol", "request_id", "installation_id", "generation", "selection_revision",
                  "selection_hash", "server_sequence", "server_issued_at", "status", "code", "data"})
    if value["protocol"] != PROTOCOL_V2:
        raise Fault("unsupported_protocol")
    integer(value["server_issued_at"], 1)
    from .protocol import CODES
    if (value["status"] not in ("ok", "pending", "partial", "denied", "error")
            or not isinstance(value["code"], str) or value["code"] not in CODES):
        raise Fault("payload_invalid")
    issued = value["server_issued_at"]
    if value["status"] in ("denied", "error"):
        if any(value[k] is not None for k in ("installation_id", "generation", "selection_revision",
                                              "selection_hash")):
            raise Fault("payload_invalid")
        code, data = value["code"], value["data"]
        if code == "sequence_conflict":
            mark = integer(value["server_sequence"], 0)
            if data != {"server_sequence": mark}:
                raise Fault("payload_invalid")
            raise Fault(code, server_issued_at=issued, data={"server_sequence": mark})
        if value["server_sequence"] is not None:
            raise Fault("payload_invalid")
        if code == "revoked":
            exact(data, {"reason"})
            if data["reason"] not in REVOCATION_REASONS:
                raise Fault("payload_invalid")
            raise Fault(code, server_issued_at=issued, data={"reason": data["reason"]})
        if data is not None:
            raise Fault("payload_invalid")
        raise Fault(code, server_issued_at=issued)
    if value["request_id"] != request["request_id"]:
        raise Fault("conflict")
    uuid(value["installation_id"])
    integer(value["generation"], 1, INT_MAX)
    data = value["data"]
    unconsumed = (
        # While the customer has not confirmed, poll and status are answered
        # without storing anything: server_sequence stays the client's mark.
        (route == "poll" and isinstance(data, dict) and data.get("connection_state") == "pending")
        or (route == "status" and request["payload"].get("operation_id") is None))
    if not (value["server_sequence"] == request["sequence"]
            or (unconsumed and value["server_sequence"] == request["last_server_sequence"])):
        integer(value["server_sequence"], request["sequence"], request["sequence"])
    if route != "claim" and (value["installation_id"] != request["installation_id"]
                             or value["generation"] != request["generation"]):
        raise Fault("conflict")
    integer(value["selection_revision"], 1, SELECTION_REVISION_MAX)
    if (value["selection_revision"] != request["selection_revision"]
            or value["selection_hash"] != request["selection_hash"]):
        raise Fault("conflict")
    if not isinstance(data, dict):
        raise Fault("payload_invalid")
    if set(data) == {"request_id", "operation_id", "receipt_id", "state", "server_sequence"}:
        if route == "claim":
            raise Fault("conflict")
        uuid(data["operation_id"], nullable=True)
        uuid(data["receipt_id"])
        if (data["request_id"] != request["request_id"]
                or data["server_sequence"] != value["server_sequence"]
                or data["state"] not in RECEIPT_STATES):
            raise Fault("conflict")
        return dict(value, receipt=True)
    if route == "claim":
        exact(data, {"challenge_id", "challenge_nonce", "expires_at", "account_label",
                     "brand_label", "home_label", "key_id", "selection", "pairing_state"})
        uuid(data["challenge_id"])
        integer(data["expires_at"], issued + 1)
        if (data["pairing_state"] != "claimed" or data["key_id"] != request["key_id"]
                or data["selection"] != request["payload"]["selection"]):
            raise Fault("conflict")
        if not isinstance(data["account_label"], str) or not re.fullmatch(
                r"HelpDraft account [a-f0-9]{12}", data["account_label"]):
            raise Fault("payload_invalid")
        text(data["brand_label"], 128, 512)
        text(data["home_label"], 128, 512)
        unb64(data["challenge_nonce"], 32)
    elif route == "confirm":
        exact(data, {"pairing_state", "expires_at"})
        if data["pairing_state"] != "locally_confirmed":
            raise Fault("conflict")
        integer(data["expires_at"], issued + 1)
    elif route == "poll":
        optional = {"live"} if "live" in request["payload"] and isinstance(data, dict) and "live" in data else set()
        exact(data, {"connection_state", "lease", "command", "next_poll_after"} | optional)
        if optional and type(data["live"]) is not bool:
            raise Fault("payload_invalid")
        integer(data["next_poll_after"], LIMITS["next_poll_after_min"], LIMITS["next_poll_after_max"])
        if data["connection_state"] not in ("active", "pending"):
            raise Fault("payload_invalid")
        if data["connection_state"] == "pending" and (data["lease"] is not None or data["command"] is not None):
            raise Fault("forbidden")
        if (data["command"] is None) != (data["lease"] is None):
            raise Fault("forbidden")
    elif route == "inventory":
        exact(data, {"operation_id", "receipt_id", "result", "received_at"})
        uuid(data["receipt_id"])
        integer(data["received_at"], 1)
        if (data["operation_id"] != request["payload"]["operation_id"]
                or data["result"] not in ("accepted", "partial")):
            raise Fault("conflict")
    elif route == "status":
        discovery = request["payload"].get("discovery")
        guardian = request["payload"].get("guardian")
        fields = {"operation_id", "operation_state"}
        extra_fields = set()
        if discovery is not None and "discovery" in data:
            extra_fields.add("discovery")
        if guardian is not None and "guardian" in data:
            extra_fields.add("guardian")
        exact(data, fields | extra_fields)
        if (data["operation_id"] != request["payload"]["operation_id"]
                or data["operation_state"] not in ("accepted", "conflict", "expired", "partial",
                                                   "pending", "reading", None)):
            raise Fault("conflict")
        report = data.get("discovery")
        if discovery is not None and "approval_id" in discovery:
            exact(report, {"approval_id", "selection_revision", "selection_hash"})
            if (report["approval_id"] != discovery["approval_id"]
                    or integer(report["selection_revision"], 2, SELECTION_REVISION_MAX)
                    != request["selection_revision"] + 1
                    or report["selection_hash"] != discovery["selection_hash"]
                    or value["server_sequence"] != request["sequence"]):
                raise Fault("conflict")
        elif report is not None:
            exact(report, {"approval_id", "entities"})
            uuid(report["approval_id"])
            if (selection(report["entities"], False) != report["entities"]
                    or len(report["entities"]) > DISCOVERY_MAX_CANDIDATES):
                raise Fault("payload_invalid")
    elif route == "disconnect":
        exact(data, {"connection_state"})
        if data["connection_state"] != "revoked":
            raise Fault("conflict")
    elif route == "receipt":
        exact(data, {"request_id", "operation_id", "command_id", "receipt_id", "state",
                     "server_sequence"})
        command_uuid(data["receipt_id"])
        if (data["request_id"] != request["request_id"]
                or data["operation_id"] != request["payload"]["operation_id"]
                or data["command_id"] != request["payload"]["command_id"]
                or data["server_sequence"] != value["server_sequence"]
                or not isinstance(data["state"], str)):
            raise Fault("conflict")
    return value


# -- snapshot (client mirror of HomeModelPolicy::normalizeSnapshot) ---------
def _bad():
    raise Fault("payload_invalid")


def _timestamp(value, required: bool) -> None:
    if not required and value is None:
        return
    if not isinstance(value, str) or len(value) > 35 or not TIMESTAMP.fullmatch(value):
        _bad()
    try:
        datetime.strptime(value[:19], "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        _bad()


def attribute_ok(rule: dict, value) -> bool:
    if rule.get("nullable") and value is None:
        return True
    kind = rule["type"]
    if kind == "friendly_name":
        return text_ok(value, LIMITS["friendly_name_chars"], LIMITS["friendly_name_bytes"])
    if kind == "text":
        return text_ok(value, LIMITS["text_chars"], LIMITS["text_bytes"])
    if kind == "integer":
        return type(value) is int and rule["min"] <= value <= rule["max"]
    if kind == "number":
        return (type(value) in (int, float) and math.isfinite(value)
                and rule["min"] <= value <= rule["max"])
    if kind == "boolean":
        return type(value) is bool
    if kind == "enum":
        return isinstance(value, str) and value in rule["values"]
    if kind == "enum_list":
        return (isinstance(value, list) and len(value) <= rule["max_items"]
                and len(set(map(repr, value))) == len(value)
                and all(isinstance(v, str) and v in rule["values"] for v in value))
    if kind == "rgb":
        return (isinstance(value, list) and len(value) == 3
                and all(type(v) is int and 0 <= v <= 255 for v in value))
    return kind == "sensor_unit"


def _entity_value(record: dict, item: dict) -> None:
    status = record["status"]
    if status not in ("ok", "unknown", "unavailable", "unsupported", "error") or not isinstance(
            record["attributes"], dict):
        _bad()
    for key in ("last_changed", "last_updated"):
        if status in ("unsupported", "error") and record[key] is not None:
            _bad()
        _timestamp(record[key], status == "ok")
    if status != "ok":
        literal = status if status in ("unknown", "unavailable") else None
        if record["attributes"] != {} or record["state"] != literal:
            _bad()
        return
    rule = POLICY["domains"][item["domain"]]
    state = record["state"]
    if rule["states"] == "numeric_state":
        klass = POLICY["sensor_device_classes"].get(item["device_class"])
        if (klass is None or not isinstance(state, str) or len(state) > 32
                or not matches("numeric_state", state)):
            _bad()
        number = float(state)
        if not math.isfinite(number) or not klass["min"] <= number <= klass["max"]:
            _bad()
        if record["attributes"].get("unit_of_measurement") not in klass["units"]:
            _bad()
    elif not isinstance(state, str) or state not in rule["states"]:
        _bad()
    for key, value in record["attributes"].items():
        spec = rule["attributes"].get(key)
        if spec is None or not attribute_ok(spec, value):
            _bad()


def _records(items, limit: str, key: str, keys: tuple, check) -> dict:
    if not isinstance(items, list) or len(items) > LIMITS[limit]:
        _bad()
    out = {}
    for record in items:
        exact(record, set(keys))
        ident = record[key]
        if (not isinstance(ident, str) or ident in out
                or (key != "device_id" and not matches("registry_id", ident))):
            _bad()
        check(record)
        out[ident] = record
    return out


def validate_snapshot(value, selected, security_opt_in: bool) -> None:
    exact(value, set(SNAPSHOT_KEYS))
    if value["protocol"] != PROTOCOL_V2:
        raise Fault("unsupported_protocol")
    uuid(value["installation_id"])
    uuid(value["operation_id"])
    integer(value["generation"], 1, INT_MAX)
    integer(value["observed_at"], 1)
    digest(value["policy_hash"])
    integer(value["selection_revision"], 1, SELECTION_REVISION_MAX)
    if digest(value["selection_hash"]) != selection_hash(selected, security_opt_in):
        raise Fault("conflict")
    connector(value["connector"])
    config = exact(value["config"], {"version", "time_zone", "units"})
    text(config["version"], 32, 32, ascii_only=True)
    text(config["time_zone"], 64, 64, ascii_only=True)
    if value["connector"]["ha_version"] != config["version"] or not isinstance(config["units"], dict):
        _bad()
    for key, unit in config["units"].items():
        if key not in UNIT_VALUES or unit not in UNIT_VALUES[key]:
            _bad()
    chosen = {item["entity_id"]: item for item in selection(selected, security_opt_in)}

    def floor_check(f):
        if not label_ok(f["name"]):
            _bad()
        if f["level"] is not None and (type(f["level"]) is not int or not -100 <= f["level"] <= 1000):
            _bad()

    floors = _records(value["floors"], "max_floors", "floor_id", ("floor_id", "name", "level"),
                      floor_check)

    def area_check(a):
        if not label_ok(a["name"]) or (a["floor_id"] is not None and a["floor_id"] not in floors):
            _bad()

    areas = _records(value["areas"], "max_areas", "area_id", ("area_id", "name", "floor_id"),
                     area_check)
    labels = _records(value["labels"], "max_labels", "label_id", ("label_id", "name"),
                      lambda l: None if label_ok(l["name"]) else _bad())

    def device_check(d):
        if not matches("device_id", d["device_id"]) or (
                d["area_id"] is not None and d["area_id"] not in areas):
            _bad()
        for key in ("manufacturer", "model", "name"):
            if d[key] is not None and not label_ok(d[key]):
                _bad()

    devices = _records(value["devices"], "max_devices", "device_id",
                       ("device_id", "area_id", "manufacturer", "model", "name"), device_check)
    records = value["entities"]
    if not isinstance(records, list) or len(records) != len(chosen):
        _bad()
    used = {"device": set(), "area": set(), "label": set(), "floor": set()}
    seen = set()
    for record in records:
        exact(record, set(ENTITY_KEYS))
        ident = record["entity_id"]
        if ident not in chosen or ident in seen:
            _bad()
        seen.add(ident)
        item = chosen[ident]
        if record["domain"] != item["domain"] or record["device_class"] != item["device_class"]:
            _bad()
        if record["device_id"] is not None:
            if record["device_id"] not in devices:
                _bad()
            used["device"].add(record["device_id"])
        if record["area_id"] is not None:
            if record["area_id"] not in areas:
                _bad()
            used["area"].add(record["area_id"])
        entity_labels = record["labels"]
        if (not isinstance(entity_labels, list) or len(entity_labels) > LIMITS["max_labels_per_entity"]
                or len(set(map(repr, entity_labels))) != len(entity_labels)):
            _bad()
        for label in entity_labels:
            if label not in labels:
                _bad()
            used["label"].add(label)
        _entity_value(record, item)
    for device in devices.values():
        if device["area_id"] is not None:
            used["area"].add(device["area_id"])
    for area in areas.values():
        if area["floor_id"] is not None:
            used["floor"].add(area["floor_id"])
    for kind, found in (("device", devices), ("area", areas), ("label", labels), ("floor", floors)):
        if set(found) - used[kind]:
            _bad()  # Minimization: only records the selected entities reference.

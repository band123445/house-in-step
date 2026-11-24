"""Strict ha-read-only/1 (P1) wire types, unchanged from the v4 connector.

The server side is Hub Modules/HomeAssistant (ConnectorRequestVerifier,
InventoryPolicy, PairingChallenge). The rules here mirror the frozen v4 client
in services/home-assistant-connector/src/helpdraft_ha/protocol.py so that the
integration speaks the same protocol without any server change.
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import uuid
from datetime import datetime
from decimal import Decimal, InvalidOperation
from urllib.parse import urlsplit

MAX_BODY = 131072
PROTOCOL = "ha-read-only/1"
ENTITY_RE = re.compile(r"[a-z_]+[.][a-z0-9_]+")
HEX64 = re.compile(r"[a-f0-9]{64}")
ROUTE_PREFIX = "/api/home-assistant/v1/connector/"
ROUTES = {name: ROUTE_PREFIX + name
          for name in ("claim", "confirm", "poll", "inventory", "status", "disconnect")}
# Paths that may be signed: P1 above plus ha-home-model/2 (protocol_v2.ROUTES_V2).
SIGNED_PATHS = frozenset(ROUTES.values()) | frozenset(
    "/api/home-assistant/v2/connector/" + name
    for name in (*ROUTES, "pairing/start", "pairing/result", "receipt"))  # + B1, 2.1 receipts
ACTIONS = {"claim": "pairing.claim", "confirm": "pairing.local_confirm", "poll": "inventory.poll",
           "inventory": "inventory.result", "status": "transport.status",
           "disconnect": "consent.disconnect",
           "receipt": "command.receipt"}  # ha-home-model/2.1 only (never on P1 routes)
CODES = frozenset({
    "ok", "pending", "empty_selection", "partial", "unsupported_entity", "unsupported_protocol",
    "unsupported_ha_version", "stale", "offline", "forbidden", "revoked", "expired", "conflict",
    "replay", "rate_limited", "payload_invalid", "payload_too_large",
    "home_current_authorization_unavailable", "dependency_unavailable", "setup_unavailable",
    "rollback_conflict", "sequence_conflict", "denied", "consent_renewal_required",
    "payload_mismatch"})
COMMON_RESPONSE = frozenset({"protocol", "request_id", "installation_id", "generation",
                             "selection_revision", "selection_hash", "server_sequence",
                             "server_issued_at", "status", "code", "data"})
RECEIPT_KEYS = frozenset({"request_id", "operation_id", "receipt_id", "state", "server_sequence"})
CONNECTOR_STATES = ("idle", "reading", "offline", "disabled", "conflict")
CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
LIGHT_MODES = frozenset({"onoff", "brightness", "color_temp", "hs", "xy", "rgb", "rgbw",
                         "rgbww", "white"})
UNIT_VALUES = {"temperature": ("Celsius", "Fahrenheit"), "length": ("km", "mi"),
               "mass": ("g", "lb"), "pressure": ("Pa", "psi"), "volume": ("L", "gal")}
INT_MAX = 2147483647


class Fault(Exception):
    """Protocol fault carrying only a known code (never raw values or secrets)."""

    def __init__(self, code: str, *, http_status: int | None = None,
                 server_issued_at: int | None = None, data: dict | None = None) -> None:
        self.code = code if code in CODES else "payload_invalid"
        self.http_status = http_status
        self.retry_after: float | None = None  # Clamped Retry-After of a 429/503 reply.
        self.server_issued_at = server_issued_at
        self.data = data or {}  # Only validated server extras (v2: server_sequence, reason).
        super().__init__(self.code)


def exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise Fault("payload_invalid")
    return value


def integer(value, low=0, high=9223372036854775807):
    if type(value) is not int or not low <= value <= high:
        raise Fault("payload_invalid")
    return value


def identifier(value, nullable=False):
    if value is None and nullable:
        return value
    if not isinstance(value, str):
        raise Fault("payload_invalid")
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError):
        raise Fault("payload_invalid") from None
    if str(parsed) != value:
        raise Fault("payload_invalid")
    return value


def digest(value):
    if not isinstance(value, str) or not HEX64.fullmatch(value):
        raise Fault("payload_invalid")
    return value


def text(value, chars, bytes_limit, *, ascii_only=False):
    if not isinstance(value, str) or len(value) > chars:
        raise Fault("payload_invalid")
    try:
        raw = value.encode("utf-8", "strict")
    except UnicodeError:
        raise Fault("payload_invalid") from None
    if len(raw) > bytes_limit or (ascii_only and not value.isascii()) or "\0" in value:
        raise Fault("payload_invalid")
    return value


def b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def unb64(value, size):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise Fault("payload_invalid")
    try:
        decoded = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except (ValueError, TypeError):
        raise Fault("payload_invalid") from None
    if (size is not None and len(decoded) != size) or b64(decoded) != value:
        raise Fault("payload_invalid")
    return decoded


def _tree(value, level=0, max_depth=8):
    if level > max_depth:
        raise Fault("payload_invalid")
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise Fault("payload_invalid")
            _tree(item, level + 1, max_depth)
    elif isinstance(value, list):
        for item in value:
            _tree(item, level + 1, max_depth)
    elif isinstance(value, float) and not math.isfinite(value):
        raise Fault("payload_invalid")
    elif isinstance(value, str):
        try:
            value.encode("utf-8", "strict")
        except UnicodeError:
            raise Fault("payload_invalid") from None
    elif value is not None and not isinstance(value, (str, int, float, bool)):
        raise Fault("payload_invalid")


def encode(value, limit=MAX_BODY, depth=8) -> bytes:
    _tree(value, max_depth=depth)
    try:
        raw = json.dumps(value, ensure_ascii=False, separators=(",", ":"),
                         sort_keys=True, allow_nan=False).encode("utf-8")
    except (ValueError, TypeError, UnicodeError):
        raise Fault("payload_invalid") from None
    if len(raw) > limit:
        raise Fault("payload_too_large")
    return raw


def decode(raw, limit=MAX_BODY, depth=8) -> dict:
    if not isinstance(raw, bytes) or len(raw) > limit:
        raise Fault("payload_too_large")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise Fault("payload_invalid")

    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise Fault("payload_invalid")
            result[key] = value
        return result

    def constant(_value):
        raise Fault("payload_invalid")

    try:
        result = json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=pairs,
                            parse_constant=constant)
    except (UnicodeError, ValueError, RecursionError):
        raise Fault("payload_invalid") from None
    if not isinstance(result, dict):
        raise Fault("payload_invalid")
    _tree(result, max_depth=depth)
    return result


def pairing_code(value) -> str:
    """Normalise the one-time code shown in My Home (128 bits, Crockford base32)."""
    if not isinstance(value, str):
        raise Fault("payload_invalid")
    value = "".join(value.split()).replace("-", "").upper()
    if len(value) != 26 or any(c not in CROCKFORD for c in value):
        raise Fault("payload_invalid")
    if CROCKFORD.index(value[-1]) & 3:
        raise Fault("payload_invalid")
    return value


def server_origin(value) -> str:
    """Normalise the HelpDraft address to an https origin (no path, query or credentials)."""
    if not isinstance(value, str):
        raise Fault("payload_invalid")
    raw = value.strip()
    if "://" not in raw:
        raw = "https://" + raw
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError:
        raise Fault("payload_invalid") from None
    host = (parts.hostname or "").lower()
    if (parts.scheme.lower() != "https" or not host or parts.username or parts.password
            or parts.query or parts.fragment or parts.path not in ("", "/")
            or len(host) > 253 or any(c.isspace() for c in raw)):
        raise Fault("payload_invalid")
    if ":" in host:
        host = "[" + host + "]"
    return "https://" + host + (f":{port}" if port not in (None, 443) else "")


def server_supported(domain: str, device_class) -> bool:
    """Exactly the entity types InventoryPolicy::normalizeSelection accepts."""
    return ((domain == "light" and device_class is None)
            or (domain == "binary_sensor" and device_class == "motion")
            or (domain == "sensor" and device_class in ("temperature", "illuminance")))


def selection(value):
    if not isinstance(value, list) or len(value) > 100:
        raise Fault("payload_invalid")
    result, seen = [], set()
    for item in value:
        exact(item, {"entity_id", "domain", "device_class"})
        entity = text(item["entity_id"], 255, 255, ascii_only=True)
        if (not ENTITY_RE.fullmatch(entity) or entity in seen
                or item["domain"] != entity.split(".")[0]):
            raise Fault("payload_invalid")
        if not server_supported(item["domain"], item["device_class"]):
            raise Fault("unsupported_entity")
        seen.add(entity)
        result.append({"device_class": item["device_class"], "domain": item["domain"],
                       "entity_id": entity})
    return sorted(result, key=lambda item: item["entity_id"])


def selection_hash(value) -> str:
    return hashlib.sha256(encode(selection(value))).hexdigest()


def canonical(path: str, timestamp: int, nonce: str, raw: bytes) -> bytes:
    """ConnectorRequestVerifier::canonical('POST', route, timestamp, nonce, raw)."""
    if path not in SIGNED_PATHS or not isinstance(raw, bytes):
        raise Fault("payload_invalid")
    return ("POST\n" + path + "\n" + str(timestamp) + "\n" + nonce + "\n"
            + hashlib.sha256(raw).hexdigest()).encode("ascii")


def validate_request(route, value, selected):
    """Client-side mirror of the server request checks before anything is signed."""
    exact(value, {"protocol", "request_id", "installation_id", "generation", "key_id", "sequence",
                  "issued_at", "expires_at", "selection_revision", "selection_hash", "action",
                  "last_server_sequence", "payload"})
    if route not in ACTIONS or value["protocol"] != PROTOCOL or value["action"] != ACTIONS[route]:
        raise Fault("unsupported_protocol")
    identifier(value["request_id"])
    digest(value["key_id"])
    digest(value["selection_hash"])
    integer(value["sequence"], 1)
    integer(value["last_server_sequence"], 0)
    integer(value["issued_at"], 1)
    integer(value["expires_at"], value["issued_at"] + 1, value["issued_at"] + 30)
    integer(value["selection_revision"], 1, INT_MAX)
    if value["selection_hash"] != selection_hash(selected):
        raise Fault("conflict")
    payload = value["payload"]
    if route == "claim":
        if (value["installation_id"] is not None or type(value["generation"]) is not int
                or value["generation"] != 0):
            raise Fault("payload_invalid")
        if value["last_server_sequence"] != 0 or value["selection_revision"] != 1:
            raise Fault("payload_invalid")
        exact(payload, {"pairing_code", "public_key", "selection"})
        if payload["selection"] != selection(selected):
            raise Fault("conflict")
        pairing_code(payload["pairing_code"])
        unb64(payload["public_key"], 32)
        return
    identifier(value["installation_id"])
    integer(value["generation"], 1, INT_MAX)
    if route == "confirm":
        exact(payload, {"challenge_id", "challenge_nonce", "consent"})
        identifier(payload["challenge_id"])
        if payload["consent"] is not True:
            raise Fault("payload_invalid")
        unb64(payload["challenge_nonce"], 32)
    elif route == "poll":
        exact(payload, {"connector_instance_id", "last_operation_id"})
        identifier(payload["connector_instance_id"])
        identifier(payload["last_operation_id"], nullable=True)
    elif route == "inventory":
        exact(payload, {"operation_id", "lease_id", "snapshot"})
        identifier(payload["operation_id"])
        identifier(payload["lease_id"])
        validate_snapshot(payload["snapshot"], selected)
        for key in ("installation_id", "generation", "selection_revision", "selection_hash"):
            if payload["snapshot"][key] != value[key]:
                raise Fault("conflict")
        if payload["snapshot"]["operation_id"] != payload["operation_id"]:
            raise Fault("conflict")
    elif route == "status":
        exact(payload, {"operation_id", "connector_state"})
        identifier(payload["operation_id"], nullable=True)
        if payload["connector_state"] not in CONNECTOR_STATES:
            raise Fault("payload_invalid")
    elif route == "disconnect":
        exact(payload, {"reason"})
        if payload["reason"] != "local_owner_withdrawal":
            raise Fault("payload_invalid")


def utc(value):
    if (not isinstance(value, str) or not 1 <= len(value) <= 35 or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.][0-9]{1,6})?Z", value)):
        raise Fault("payload_invalid")
    try:
        datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        raise Fault("payload_invalid") from None


def canonical_number(state: str) -> str:
    number = Decimal(state)
    result = format(number, "f")
    if "." in result:
        result = result.rstrip("0").rstrip(".")
    if number == 0:
        result = "0"
    return result


def validate_snapshot(value, selected):
    exact(value, {"protocol", "installation_id", "generation", "selection_revision",
                  "selection_hash", "operation_id", "observed_at", "config", "entities"})
    if value["protocol"] != PROTOCOL:
        raise Fault("unsupported_protocol")
    identifier(value["installation_id"])
    identifier(value["operation_id"])
    integer(value["generation"], 1, INT_MAX)
    integer(value["selection_revision"], 1, INT_MAX)
    integer(value["observed_at"], 1)
    if digest(value["selection_hash"]) != selection_hash(selected):
        raise Fault("conflict")
    config = exact(value["config"], {"version", "time_zone", "units"})
    text(config["version"], 32, 32, ascii_only=True)
    text(config["time_zone"], 64, 64, ascii_only=True)
    units = config["units"]
    if not isinstance(units, dict) or set(units) - set(UNIT_VALUES):
        raise Fault("payload_invalid")
    for key, unit in units.items():
        if unit not in UNIT_VALUES[key]:
            raise Fault("payload_invalid")
    records = value["entities"]
    if not isinstance(records, list) or len(records) != len(selected):
        raise Fault("payload_invalid")
    expected = {item["entity_id"]: item for item in selection(selected)}
    seen = set()
    for record in records:
        exact(record, {"entity_id", "domain", "device_class", "state", "status", "attributes",
                       "last_changed", "last_updated"})
        entity = record["entity_id"]
        if entity not in expected or entity in seen:
            raise Fault("payload_invalid")
        seen.add(entity)
        item = expected[entity]
        if record["domain"] != item["domain"] or record["device_class"] != item["device_class"]:
            raise Fault("conflict")
        status, attrs = record["status"], record["attributes"]
        if status != "ok":
            if status not in ("unknown", "unavailable", "unsupported", "error") or attrs != {}:
                raise Fault("payload_invalid")
            if record["state"] != (status if status in ("unknown", "unavailable") else None):
                raise Fault("payload_invalid")
            for key in ("last_changed", "last_updated"):
                if record[key] is not None:
                    utc(record[key])
            if status in ("unsupported", "error") and (
                    record["last_changed"] is not None or record["last_updated"] is not None):
                raise Fault("payload_invalid")
            continue
        utc(record["last_changed"])
        utc(record["last_updated"])
        if not isinstance(attrs, dict):
            raise Fault("payload_invalid")
        allowed = {"friendly_name"}
        if item["domain"] == "light":
            allowed |= {"brightness", "color_temp_kelvin", "min_color_temp_kelvin",
                        "max_color_temp_kelvin", "rgb_color", "color_mode",
                        "supported_color_modes"}
        if item["domain"] == "sensor":
            allowed.add("unit_of_measurement")
        if set(attrs) - allowed:
            raise Fault("payload_invalid")
        if "friendly_name" in attrs:
            text(attrs["friendly_name"], 256, 1024)
        if item["domain"] in ("light", "binary_sensor"):
            if record["state"] not in ("on", "off"):
                raise Fault("payload_invalid")
        else:
            unit = attrs.get("unit_of_measurement")
            if unit not in (("°C", "°F") if item["device_class"] == "temperature" else ("lx",)):
                raise Fault("payload_invalid")
            state = record["state"]
            if (not isinstance(state, str) or len(state) > 32
                    or not re.fullmatch(r"-?(?:0|[1-9][0-9]*)(?:[.][0-9]+)?", state)):
                raise Fault("payload_invalid")
            try:
                number = Decimal(state)
            except InvalidOperation:
                raise Fault("payload_invalid") from None
            limits = ((Decimal("-459.67"), Decimal("1832")) if unit == "°F"
                      else (Decimal("-273.15"), Decimal("1000")) if unit == "°C"
                      else (Decimal("0"), Decimal("1000000")))
            if not number.is_finite() or not limits[0] <= number <= limits[1]:
                raise Fault("payload_invalid")
            if canonical_number(state) != state:
                raise Fault("payload_invalid")
        for name in ("brightness", "color_temp_kelvin", "min_color_temp_kelvin",
                     "max_color_temp_kelvin"):
            if attrs.get(name) is not None:
                integer(attrs[name], 0 if name == "brightness" else 1000,
                        255 if name == "brightness" else 10000)
        if attrs.get("rgb_color") is not None:
            if not isinstance(attrs["rgb_color"], list) or len(attrs["rgb_color"]) != 3:
                raise Fault("payload_invalid")
            for component in attrs["rgb_color"]:
                integer(component, 0, 255)
        if attrs.get("color_mode") is not None and (
                not isinstance(attrs["color_mode"], str) or attrs["color_mode"] not in LIGHT_MODES):
            raise Fault("payload_invalid")
        if "supported_color_modes" in attrs:
            values = attrs["supported_color_modes"]
            if (not isinstance(values, list) or len(values) > 9
                    or any(not isinstance(v, str) or v not in LIGHT_MODES for v in values)
                    or len(set(values)) != len(values)):
                raise Fault("payload_invalid")


def validate_response(route, value, request):
    """Validate a decoded server reply against the exact request that was sent.

    Denied/error envelopes raise Fault with the server code. A minimal receipt
    (lost-reply reconciliation lane) is returned as-is with ``receipt`` set.
    """
    exact(value, COMMON_RESPONSE)
    if value["protocol"] != PROTOCOL:
        raise Fault("unsupported_protocol")
    integer(value["server_issued_at"], 1)
    if (value["status"] not in ("ok", "pending", "partial", "denied", "error")
            or not isinstance(value["code"], str) or value["code"] not in CODES):
        raise Fault("payload_invalid")
    if value["status"] in ("denied", "error"):
        if value["data"] is not None or any(value[k] is not None for k in (
                "installation_id", "generation", "selection_revision", "selection_hash",
                "server_sequence")):
            raise Fault("payload_invalid")
        raise Fault(value["code"], server_issued_at=value["server_issued_at"])
    if value["request_id"] != request["request_id"]:
        raise Fault("conflict")
    identifier(value["installation_id"])
    integer(value["generation"], 1, INT_MAX)
    integer(value["server_sequence"], request["sequence"], request["sequence"])
    if route != "claim" and (value["installation_id"] != request["installation_id"]
                             or value["generation"] != request["generation"]):
        raise Fault("conflict")
    integer(value["selection_revision"], 1, INT_MAX)
    digest(value["selection_hash"])
    if (value["selection_revision"] != request["selection_revision"]
            or value["selection_hash"] != request["selection_hash"]):
        raise Fault("conflict")
    data = value["data"]
    if not isinstance(data, dict):
        raise Fault("payload_invalid")
    if set(data) == RECEIPT_KEYS:
        if route == "claim":
            raise Fault("conflict")  # A lost claim reply always needs an explicit new code.
        identifier(data["operation_id"], nullable=True)
        identifier(data["receipt_id"])
        if (data["request_id"] != request["request_id"]
                or data["server_sequence"] != value["server_sequence"]):
            raise Fault("conflict")
        if data["state"] not in ("pending", "claimed", "locally_confirmed", "idle", "reading",
                                 "accepted", "partial", "expired", "conflict", "revoked",
                                 "completed"):
            raise Fault("payload_invalid")
        value = dict(value, receipt=True)
        return value
    if route == "claim":
        exact(data, {"challenge_id", "challenge_nonce", "expires_at", "account_label",
                     "brand_label", "home_label", "key_id", "selection", "pairing_state"})
        identifier(data["challenge_id"])
        integer(data["expires_at"], value["server_issued_at"] + 1, value["server_issued_at"] + 600)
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
        integer(data["expires_at"], value["server_issued_at"] + 1)
    elif route == "poll":
        exact(data, {"connection_state", "lease", "command"})
        if data["connection_state"] not in ("active", "pending", "forbidden", "revoked",
                                            "unavailable"):
            raise Fault("payload_invalid")
        if data["connection_state"] != "active" and (
                data["lease"] is not None or data["command"] is not None):
            raise Fault("forbidden")
        if (data["command"] is None) != (data["lease"] is None):
            raise Fault("forbidden")
    elif route == "inventory":
        exact(data, {"operation_id", "receipt_id", "result", "received_at"})
        identifier(data["receipt_id"])
        integer(data["received_at"], 1)
        if (data["operation_id"] != request["payload"]["operation_id"]
                or data["result"] not in ("accepted", "duplicate", "partial")):
            raise Fault("conflict")
    elif route == "status":
        exact(data, {"operation_id", "operation_state"})
        if (data["operation_id"] != request["payload"]["operation_id"]
                or data["operation_state"] not in ("pending", "reading", "accepted", "partial",
                                                   "expired", "conflict", None)):
            raise Fault("conflict")
    elif route == "disconnect":
        exact(data, {"connection_state"})
        if data["connection_state"] != "revoked":
            raise Fault("conflict")
    return value


def validate_command(data, state, selected, server_issued_at, normalize=None):
    """Validate a poll lease/command; returns the lease duration in seconds.

    Only ``inventory.read`` exists in P1. Anything else is refused locally even
    if the server were to send it.
    """
    lease = exact(data["lease"], {"lease_id", "issued_at", "expires_at", "operation_id",
                                  "generation", "selection_revision", "selection_hash"})
    command = exact(data["command"], {"operation_id", "action", "issued_at", "expires_at",
                                      "selection_revision", "selection_hash", "entities"})
    identifier(lease["lease_id"])
    identifier(lease["operation_id"])
    identifier(command["operation_id"])
    if lease["operation_id"] != command["operation_id"]:
        raise Fault("forbidden")
    for key in ("selection_revision", "selection_hash"):
        if command[key] != state[key] or lease[key] != state[key]:
            raise Fault("conflict")
    if lease["generation"] != state["generation"]:
        raise Fault("conflict")
    if command["entities"] != (normalize or selection)(selected):
        raise Fault("conflict")
    integer(server_issued_at, 1)
    for item in (lease, command):
        integer(item["issued_at"], 1, server_issued_at)
        integer(item["expires_at"], item["issued_at"] + 1, item["issued_at"] + 30)
        if item["expires_at"] > server_issued_at + 30:
            raise Fault("payload_invalid")
    duration = min(lease["expires_at"], command["expires_at"]) - server_issued_at
    if not 0 < duration <= 30:
        raise Fault("expired")
    return command["action"], duration

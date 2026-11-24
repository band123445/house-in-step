"""Project Home Assistant states into P1 inventory records.

Only the selected entities are read, and only the attributes the server
accepts survive. Everything else stays in Home Assistant.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import Any, Mapping

from .protocol import (
    LIGHT_MODES,
    PROTOCOL,
    Fault,
    canonical_number,
    integer,
    text,
)

UNIT_MAP = {
    "temperature": {"°C": "Celsius", "°F": "Fahrenheit"},
    "length": {"km": "km", "mi": "mi"},
    "mass": {"g": "g", "lb": "lb"},
    "pressure": {"Pa": "Pa", "psi": "psi"},
    "volume": {"L": "L", "gal": "gal"},
}
NUMBER_RE = re.compile(r"-?(?:0|[1-9][0-9]*)(?:[.][0-9]+)?")


def timestamp(value: Any) -> str:
    """UTC ``YYYY-MM-DDTHH:MM:SS[.ffffff]Z`` from a datetime or ISO string."""
    if isinstance(value, str):
        if len(value) > 35:
            raise Fault("payload_invalid")
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            raise Fault("payload_invalid") from None
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise Fault("payload_invalid")
    result = value.astimezone(timezone.utc).replace(tzinfo=None).isoformat() + "Z"
    if len(result) > 35:
        raise Fault("payload_invalid")
    return result


def canonical_number_safe(value: str) -> str | None:
    """Decimal string without trailing zeros, or None if it cannot be represented."""
    try:
        result = canonical_number(value)
    except (InvalidOperation, ValueError):
        return None
    return result if len(result) <= 32 else None


def empty(item: Mapping, status: str) -> dict:
    return {"entity_id": item["entity_id"], "domain": item["domain"],
            "device_class": item["device_class"],
            "state": status if status in ("unknown", "unavailable") else None,
            "status": status, "attributes": {}, "last_changed": None, "last_updated": None}


def friendly(attrs: Mapping) -> dict:
    result = {}
    if "friendly_name" in attrs:
        try:
            label = text(attrs["friendly_name"], 256, 1024)
            result["friendly_name"] = label
        except Fault:
            pass
    return result


def project(item: Mapping, state: Any) -> dict:
    """One selected entity. ``state`` is a Home Assistant State or None."""
    if state is None:
        return empty(item, "unavailable")
    if getattr(state, "entity_id", None) != item["entity_id"]:
        return empty(item, "error")
    attrs = getattr(state, "attributes", None)
    if not isinstance(attrs, Mapping):
        return empty(item, "error")
    actual_class = attrs.get("device_class")
    if item["domain"] == "light":
        if actual_class is not None:
            return empty(item, "unsupported")
    elif actual_class != item["device_class"]:
        return empty(item, "unsupported")
    value = getattr(state, "state", None)
    if value in ("unknown", "unavailable"):
        return empty(item, value)
    try:
        changed = timestamp(getattr(state, "last_changed", None))
        updated = timestamp(getattr(state, "last_updated", None))
        clean = friendly(attrs)
        if item["domain"] in ("light", "binary_sensor"):
            if value not in ("on", "off"):
                raise Fault("payload_invalid")
            if item["domain"] == "light":
                _light_attributes(attrs, clean)
        elif item["domain"] == "sensor":
            value = _sensor_value(item, attrs, value)
            clean["unit_of_measurement"] = attrs.get("unit_of_measurement")
        else:
            return empty(item, "unsupported")
        return {"entity_id": item["entity_id"], "domain": item["domain"],
                "device_class": item["device_class"], "state": value, "status": "ok",
                "attributes": clean, "last_changed": changed, "last_updated": updated}
    except (Fault, InvalidOperation, TypeError, ValueError):
        return empty(item, "error")


def _light_attributes(attrs: Mapping, clean: dict) -> None:
    for name in ("brightness", "color_temp_kelvin", "min_color_temp_kelvin",
                 "max_color_temp_kelvin"):
        if name in attrs:
            value = attrs[name]
            if value is not None:
                if isinstance(value, float) and value.is_integer():
                    value = int(value)
                integer(value, 0 if name == "brightness" else 1000,
                        255 if name == "brightness" else 10000)
            clean[name] = value
    if "rgb_color" in attrs:
        value = attrs["rgb_color"]
        if value is not None:
            if not isinstance(value, (list, tuple)) or len(value) != 3:
                raise Fault("payload_invalid")
            value = [int(c) if isinstance(c, float) and c.is_integer() else c for c in value]
            for channel in value:
                integer(channel, 0, 255)
        clean["rgb_color"] = value
    if "color_mode" in attrs:
        value = attrs["color_mode"]
        if value is not None:
            value = str(value)
            if value not in LIGHT_MODES:
                raise Fault("payload_invalid")
        clean["color_mode"] = value
    if "supported_color_modes" in attrs:
        value = attrs["supported_color_modes"]
        if not isinstance(value, (list, tuple, set, frozenset)):
            raise Fault("payload_invalid")
        value = [str(v) for v in value]
        if len(value) > 9 or any(v not in LIGHT_MODES for v in value) or len(set(value)) != len(value):
            raise Fault("payload_invalid")
        clean["supported_color_modes"] = sorted(value)


def _sensor_value(item: Mapping, attrs: Mapping, value: Any) -> str:
    unit = attrs.get("unit_of_measurement")
    allowed = ("°C", "°F") if item["device_class"] == "temperature" else ("lx",)
    if unit not in allowed or not isinstance(value, str) or len(value) > 32:
        raise Fault("payload_invalid")
    if not NUMBER_RE.fullmatch(value):
        raise Fault("payload_invalid")
    number = Decimal(value)
    bounds = ((Decimal("-459.67"), Decimal("1832")) if unit == "°F"
              else (Decimal("-273.15"), Decimal("1000")) if unit == "°C"
              else (Decimal("0"), Decimal("1000000")))
    if not number.is_finite() or not bounds[0] <= number <= bounds[1]:
        raise Fault("payload_invalid")
    result = canonical_number(value)
    if len(result) > 32:
        raise Fault("payload_invalid")
    return result


def project_config(version: str, time_zone: str, units: Mapping[str, str]) -> dict:
    """Home Assistant version, time zone and unit system in P1 form.

    ``units`` maps temperature/length/mass/pressure/volume to Home Assistant
    unit symbols (for example hass.config.units.temperature_unit).
    """
    text(version, 32, 32, ascii_only=True)
    text(time_zone, 64, 64, ascii_only=True)
    clean = {key: values[units[key]] for key, values in UNIT_MAP.items()
             if isinstance(units.get(key), str) and units[key] in values}
    return {"version": version, "time_zone": time_zone, "units": clean}


def build_snapshot(state: Mapping, operation_id: str, observed_at: int, config: dict,
                   selected: list, states: Mapping[str, Any]) -> dict:
    """Snapshot for one leased inventory.read operation (validated by the caller)."""
    return {"protocol": PROTOCOL, "installation_id": state["installation_id"],
            "generation": state["generation"], "selection_revision": state["selection_revision"],
            "selection_hash": state["selection_hash"], "operation_id": operation_id,
            "observed_at": observed_at, "config": config,
            "entities": [project(item, states.get(item["entity_id"])) for item in selected]}

"""Build the ha-home-model/2 snapshot from Home Assistant registries and states.

Only what the selected entities reference is included (floors, areas, labels,
devices), and only the fields and values the v2 policy allows. Text that looks
like a MAC address, an IP address or a URL, or that contains control
characters, is dropped here instead of being sent (the server would refuse the
whole snapshot). Devices never carry serial numbers, connections, identifiers,
versions or configuration URLs.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any, Mapping

from .protocol import Fault
from .protocol_v2 import (
    LIMITS,
    POLICY,
    PROTOCOL_V2,
    attribute_ok,
    label_ok,
    matches,
)
from .snapshot import NUMBER_RE, canonical_number_safe, timestamp


@dataclass(frozen=True)
class FloorInfo:
    floor_id: str
    name: str
    level: int | None = None


@dataclass(frozen=True)
class AreaInfo:
    area_id: str
    name: str
    floor_id: str | None = None


@dataclass(frozen=True)
class LabelInfo:
    label_id: str
    name: str


@dataclass(frozen=True)
class DeviceInfo:
    device_id: str
    area_id: str | None = None
    manufacturer: str | None = None
    model: str | None = None
    name: str | None = None


@dataclass(frozen=True)
class EntityLink:
    """Where an entity sits: its device, effective area and its own labels."""

    entity_id: str
    device_id: str | None = None
    area_id: str | None = None
    labels: tuple = ()


@dataclass
class HomeView:
    floors: dict = field(default_factory=dict)
    areas: dict = field(default_factory=dict)
    labels: dict = field(default_factory=dict)
    devices: dict = field(default_factory=dict)
    entities: dict = field(default_factory=dict)


def _plain(value):
    """Home Assistant enums (StrEnum) to plain str; other values unchanged."""
    if isinstance(value, str) and type(value) is not str:
        return str(value.value) if hasattr(value, "value") else str(value)
    return value


def clean_attribute(spec: dict, value) -> tuple[bool, Any]:
    """Coerce one Home Assistant attribute to the policy type, or drop it."""
    kind = spec["type"]
    value = _plain(value)
    if value is None:
        return (True, None) if spec.get("nullable") else (False, None)
    if kind == "integer":
        if isinstance(value, float) and math.isfinite(value) and value.is_integer():
            value = int(value)
    elif kind == "number":
        if type(value) not in (int, float):
            return False, None
    elif kind == "enum_list":
        if not isinstance(value, (list, tuple, set, frozenset)):
            return False, None
        value = sorted(str(_plain(v)) for v in value)
    elif kind == "rgb":
        if not isinstance(value, (list, tuple)):
            return False, None
        value = [int(v) if isinstance(v, float) and math.isfinite(v) and v.is_integer() else v
                 for v in value]
    return (True, value) if attribute_ok(spec, value) else (False, None)


def empty(item: Mapping, status: str, link: dict) -> dict:
    return {"entity_id": item["entity_id"], "domain": item["domain"],
            "device_class": item["device_class"], **link,
            "state": status if status in ("unknown", "unavailable") else None,
            "status": status, "attributes": {}, "last_changed": None, "last_updated": None}


def project_entity(item: Mapping, state: Any, link: dict) -> dict:
    """One selected entity as a v2 record (``link``: device_id, area_id, labels)."""
    if state is None:
        return empty(item, "unavailable", link)
    if getattr(state, "entity_id", None) != item["entity_id"]:
        return empty(item, "error", link)
    attrs = getattr(state, "attributes", None)
    if not isinstance(attrs, Mapping):
        return empty(item, "error", link)
    actual = attrs.get("device_class")
    if _plain(actual) != item["device_class"]:
        return empty(item, "unsupported", link)
    value = getattr(state, "state", None)
    if value in ("unknown", "unavailable"):
        return empty(item, value, link)
    rule = POLICY["domains"][item["domain"]]
    try:
        changed = timestamp(getattr(state, "last_changed", None))
        updated = timestamp(getattr(state, "last_updated", None))
    except Fault:
        return empty(item, "error", link)
    clean: dict = {}
    if rule["states"] == "numeric_state":
        klass = POLICY["sensor_device_classes"].get(item["device_class"])
        unit = _plain(attrs.get("unit_of_measurement"))
        if klass is None or unit not in klass["units"]:
            return empty(item, "unsupported", link)
        if not isinstance(value, str) or len(value) > 32 or not NUMBER_RE.fullmatch(value):
            return empty(item, "error", link)
        try:
            number = Decimal(value)
        except InvalidOperation:
            return empty(item, "error", link)
        if not number.is_finite() or not klass["min"] <= number <= klass["max"]:
            return empty(item, "error", link)
        value = canonical_number_safe(value)
        if value is None or not matches("numeric_state", value):
            return empty(item, "error", link)
        if unit is not None:
            clean["unit_of_measurement"] = unit
    elif value not in rule["states"]:
        return empty(item, "unsupported", link)
    for name, spec in rule["attributes"].items():
        if name == "unit_of_measurement" or name not in attrs:
            continue
        ok, cleaned = clean_attribute(spec, attrs[name])
        if ok:
            clean[name] = cleaned
    return {"entity_id": item["entity_id"], "domain": item["domain"],
            "device_class": item["device_class"], **link, "state": value, "status": "ok",
            "attributes": clean, "last_changed": changed, "last_updated": updated}


class _Model:
    """Collects only the records the selected entities reference."""

    def __init__(self, view: HomeView) -> None:
        self.view = view
        self.floors: dict = {}
        self.areas: dict = {}
        self.labels: dict = {}
        self.devices: dict = {}

    def floor(self, floor_id) -> str | None:
        info = self.view.floors.get(floor_id) if matches("registry_id", floor_id) else None
        if info is None or not label_ok(info.name):
            return None
        if len(self.floors) >= LIMITS["max_floors"] and floor_id not in self.floors:
            return None
        level = info.level if type(info.level) is int and -100 <= info.level <= 1000 else None
        self.floors[floor_id] = {"floor_id": floor_id, "name": info.name, "level": level}
        return floor_id

    def area(self, area_id) -> str | None:
        info = self.view.areas.get(area_id) if matches("registry_id", area_id) else None
        if info is None or not label_ok(info.name):
            return None
        if area_id not in self.areas:
            if len(self.areas) >= LIMITS["max_areas"]:
                return None
            self.areas[area_id] = {"area_id": area_id, "name": info.name,
                                   "floor_id": self.floor(info.floor_id) if info.floor_id else None}
        return area_id

    def label(self, label_id) -> str | None:
        info = self.view.labels.get(label_id) if matches("registry_id", label_id) else None
        if info is None or not label_ok(info.name):
            return None
        if label_id not in self.labels:
            if len(self.labels) >= LIMITS["max_labels"]:
                return None
            self.labels[label_id] = {"label_id": label_id, "name": info.name}
        return label_id

    def device(self, device_id) -> str | None:
        info = self.view.devices.get(device_id) if matches("device_id", device_id) else None
        if info is None:
            return None
        if device_id not in self.devices:
            if len(self.devices) >= LIMITS["max_devices"]:
                return None
            safe = {key: value if value is not None and label_ok(value) else None
                    for key, value in (("manufacturer", info.manufacturer), ("model", info.model),
                                       ("name", info.name))}
            self.devices[device_id] = {"device_id": device_id,
                                       "area_id": self.area(info.area_id) if info.area_id else None,
                                       **safe}
        return device_id

    def link(self, entity_id: str) -> dict:
        info = self.view.entities.get(entity_id)
        if info is None:
            return {"device_id": None, "area_id": None, "labels": []}
        labels = []
        for label_id in sorted(set(info.labels)):
            if len(labels) >= LIMITS["max_labels_per_entity"]:
                break
            if self.label(label_id) is not None:
                labels.append(label_id)
        return {"device_id": self.device(info.device_id) if info.device_id else None,
                "area_id": self.area(info.area_id) if info.area_id else None,
                "labels": labels}


def build_home_model(state: Mapping, operation_id: str, observed_at: int, policy_hash: str,
                     connector: dict, config: dict, selected: list, states: Mapping[str, Any],
                     view: HomeView) -> dict:
    model = _Model(view)
    entities = []
    for item in selected:
        link = model.link(item["entity_id"])
        entities.append(project_entity(item, states.get(item["entity_id"]), link))
    return {"protocol": PROTOCOL_V2, "installation_id": state["installation_id"],
            "generation": state["generation"], "selection_revision": state["selection_revision"],
            "selection_hash": state["selection_hash"], "operation_id": operation_id,
            "observed_at": observed_at, "policy_hash": policy_hash,
            "connector": dict(connector, capabilities=list(connector["capabilities"])),
            "config": config,
            "floors": sorted(model.floors.values(), key=lambda r: r["floor_id"]),
            "areas": sorted(model.areas.values(), key=lambda r: r["area_id"]),
            "labels": sorted(model.labels.values(), key=lambda r: r["label_id"]),
            "devices": sorted(model.devices.values(), key=lambda r: r["device_id"]),
            "entities": entities}

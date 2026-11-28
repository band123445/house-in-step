"""Home Assistant side of the integration: registries, states, HTTP, logbook, repairs,
and the ports of the local executor (service calls for leased T1 commands).

Everything here uses Home Assistant's internal APIs. There is no REST call to
Home Assistant itself and no long-lived access token.
"""
from __future__ import annotations

import asyncio
import copy
import math
from typing import Any, Callable, Collection, Mapping

import aiohttp
from homeassistant.const import __version__ as HA_VERSION
from homeassistant.core import Context, HomeAssistant, callback
from homeassistant.helpers import area_registry as ar
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers import floor_registry as fr
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers import label_registry as lr
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.event import async_track_state_change_event
from homeassistant.helpers.storage import Store

from .client import TransportError
from .const import (
    DOMAIN,
    INTEGRATION_VERSION,
    ISSUE_CONNECTION_CONFLICT,
    ISSUE_CONNECTION_REVOKED,
    ISSUE_CONSENT_RENEWAL,
    ISSUE_MANAGED_AUTOMATION_REVIEW,
    ISSUE_HA_VERSION_UNSUPPORTED,
    ISSUE_PAIRING_NOT_CONFIRMED,
    ISSUE_SCOPE_REQUIRES_REPAIR,
    ISSUE_SCOPE_WIDENED,
    STORAGE_VERSION,
    TITLE,
)
from .executor import RAW_ATTRIBUTES
from .light_settings import valid_rgb
from .home_model import AreaInfo, DeviceInfo, EntityLink, FloorInfo, HomeView, LabelInfo
from .policy import Candidate, security_category
from .protocol_v2 import POLICY
from .protocol import MAX_BODY, Fault
from .snapshot import project_config

EVENT_LOGBOOK_ENTRY = "logbook_entry"


def retry_after_seconds(value: str | None) -> float | None:
    """Retry-After as delta-seconds (an HTTP date or anything else is ignored)."""
    if value is None:
        return None
    value = value.strip()
    if not value.isascii() or not value.isdigit() or len(value) > 6:
        return None
    return float(int(value))


class AiohttpTransport:
    """Outbound HTTPS via Home Assistant's shared client session (TLS verified)."""

    def __init__(self, session: aiohttp.ClientSession) -> None:
        self._session = session

    async def post(self, url: str, headers: dict[str, str], body: bytes,
                   timeout: float) -> tuple[int, bytes, float | None]:
        try:
            async with self._session.post(
                    url, data=body, headers=headers, allow_redirects=False,
                    timeout=aiohttp.ClientTimeout(total=timeout)) as response:
                chunks, size = [], 0
                async for chunk in response.content.iter_chunked(8192):
                    size += len(chunk)
                    if size > MAX_BODY:
                        raise Fault("payload_too_large")
                    chunks.append(chunk)
                return (response.status, b"".join(chunks),
                        retry_after_seconds(response.headers.get("Retry-After")))
        except (aiohttp.ClientError, asyncio.TimeoutError):
            raise TransportError from None


def make_transport(hass: HomeAssistant) -> AiohttpTransport:
    return AiohttpTransport(async_get_clientsession(hass))


def make_store(hass: HomeAssistant, key: str) -> Store:
    return Store(hass, STORAGE_VERSION, key, private=True, atomic_writes=True)


@callback
def collect_candidates(hass: HomeAssistant, entity_ids: list[str] | None = None) -> list[Candidate]:
    entities = er.async_get(hass)
    devices = dr.async_get(hass)
    result = []
    states = hass.states.async_all() if entity_ids is None else read_states(hass, entity_ids).values()
    for state in states:
        if state is None:
            continue
        entry = entities.async_get(state.entity_id)
        area_id, disabled, hidden, category = None, False, False, None
        if entry is not None:
            area_id = entry.area_id
            if area_id is None and entry.device_id:
                device = devices.async_get(entry.device_id)
                area_id = device.area_id if device is not None else None
            disabled = entry.disabled_by is not None
            hidden = entry.hidden_by is not None
            if entry.entity_category is not None:
                category = str(getattr(entry.entity_category, "value", entry.entity_category))
        device_class = state.attributes.get("device_class")
        result.append(Candidate(
            entity_id=state.entity_id, domain=state.domain,
            device_class=device_class if isinstance(device_class, str) else None,
            area_id=area_id, name=state.name, disabled=disabled, hidden=hidden,
            entity_category=category))
    return result


@callback
def area_choices(hass: HomeAssistant) -> list[tuple[str, str]]:
    areas = ar.async_get(hass).async_list_areas()
    return sorted(((area.id, area.name) for area in areas), key=lambda item: item[1].casefold())


@callback
def read_states(hass: HomeAssistant, entity_ids: list[str]) -> Mapping[str, Any]:
    return {entity_id: hass.states.get(entity_id) for entity_id in entity_ids}


@callback
def read_config(hass: HomeAssistant) -> dict:
    units = hass.config.units
    return project_config(HA_VERSION, str(hass.config.time_zone), {
        "temperature": units.temperature_unit, "length": units.length_unit,
        "mass": units.mass_unit, "pressure": units.pressure_unit,
        "volume": units.volume_unit})


@callback
def collect_home_view(hass: HomeAssistant, entity_ids: list[str]) -> HomeView:
    """Registry facts for the selected entities only (home_model applies the policy)."""
    entities = er.async_get(hass)
    devices = dr.async_get(hass)
    areas = ar.async_get(hass)
    floors = fr.async_get(hass)
    labels = lr.async_get(hass)
    view = HomeView()

    def add_area(area_id):
        if not area_id or area_id in view.areas:
            return
        area = areas.async_get_area(area_id)
        if area is None:
            return
        floor_id = getattr(area, "floor_id", None)
        view.areas[area_id] = AreaInfo(area_id=area_id, name=area.name, floor_id=floor_id)
        if floor_id and floor_id not in view.floors:
            floor = floors.async_get_floor(floor_id)
            if floor is not None:
                view.floors[floor_id] = FloorInfo(floor_id=floor_id, name=floor.name,
                                                  level=floor.level)

    for entity_id in entity_ids:
        entry = entities.async_get(entity_id)
        if entry is None:
            continue
        device = devices.async_get(entry.device_id) if entry.device_id else None
        area_id = entry.area_id or (device.area_id if device is not None else None)
        add_area(area_id)
        if device is not None and device.id not in view.devices:
            add_area(device.area_id)
            # Only these fields: no serial number, versions, connections,
            # identifiers or configuration URL ever leave Home Assistant.
            view.devices[device.id] = DeviceInfo(
                device_id=device.id, area_id=device.area_id, manufacturer=device.manufacturer,
                model=device.model, name=device.name_by_user or device.name)
        for label_id in entry.labels or ():
            if label_id not in view.labels:
                label = labels.async_get_label(label_id)
                if label is not None:
                    view.labels[label_id] = LabelInfo(label_id=label_id, name=label.name)
        view.entities[entity_id] = EntityLink(entity_id=entity_id,
                                              device_id=device.id if device else None,
                                              area_id=area_id,
                                              labels=tuple(sorted(entry.labels or ())))
    return view


INSTALL_TYPES = {"Home Assistant OS": "haos", "Home Assistant Supervised": "supervised",
                 "Home Assistant Container": "container", "Home Assistant Core": "core"}


async def async_connector_info(hass: HomeAssistant,
                               capabilities: list[str] | None = None) -> dict:
    """C2 ``connector``: integration and Home Assistant versions, install type."""
    install_type = "unknown"
    try:
        from homeassistant.helpers.system_info import async_get_system_info
        info = await async_get_system_info(hass)
        install_type = INSTALL_TYPES.get(info.get("installation_type"), "unknown")
    except Exception:  # noqa: BLE001 - informational only; never blocks pairing.
        install_type = "unknown"
    return {"integration_version": INTEGRATION_VERSION, "ha_version": HA_VERSION,
            "install_type": install_type,
            "capabilities": list(capabilities or ["inventory.read"])}


@callback
def logbook(hass: HomeAssistant, message: str, entity_id: str | None = None) -> None:
    event = {"name": TITLE, "message": message, "domain": DOMAIN}
    if entity_id:
        event["entity_id"] = entity_id
    hass.bus.async_fire(EVENT_LOGBOOK_ENTRY, event)


# -- executor ports (ha-home-model/2.1 control.t1) ------------------------------
@callback
def read_raw_state(hass: HomeAssistant, entity_id: str) -> dict | None:
    """The executor's JSON-safe view of one entity: state and the attributes it compares."""
    state = hass.states.get(entity_id)
    if state is None:
        return None
    attributes = {}
    for key in RAW_ATTRIBUTES:
        value = state.attributes.get(key)
        if key == "color_mode" and value is not None:
            attributes[key] = str(getattr(value, "value", value))  # Compared for Undo only.
        elif key == "rgb_color" and valid_rgb(value):
            attributes[key] = list(value)
        elif isinstance(value, bool) or (isinstance(value, (int, float)) and math.isfinite(value)):
            attributes[key] = value
    if entity_id.startswith("light."):
        modes = state.attributes.get("supported_color_modes")
        if isinstance(modes, (set, frozenset, list, tuple)):
            attributes["supported_color_modes"] = sorted(str(getattr(mode, "value", mode)) for mode in modes)
        for key in ("min_color_temp_kelvin", "max_color_temp_kelvin", "supported_features"):
            value = state.attributes.get(key)
            if isinstance(value, int) and not isinstance(value, bool):
                attributes[key] = int(value)
    return {"entity_id": entity_id, "state": str(state.state), "attributes": attributes}


@callback
def climate_allows(hass: HomeAssistant, entity_id: str, action: str, value) -> bool:
    state = hass.states.get(entity_id)
    if state is None or state.state in ("unavailable", "unknown"):
        return False
    attrs = state.attributes
    if hass.config.units.temperature_unit != "°C" or attrs.get("temperature_unit") != "°C":
        return False
    if action == "climate.set_hvac_mode":
        modes = attrs.get("hvac_modes")
        return value in ("heat", "auto") and isinstance(modes, (list, tuple)) and value in modes
    low, high = attrs.get("min_temp"), attrs.get("max_temp")
    features = attrs.get("supported_features")
    # The target-temperature capability is bit 1 (ClimateEntityFeature.TARGET_TEMPERATURE).
    return (action == "climate.set_temperature" and isinstance(features, int) and features & 1 == 1
            and type(value) is int and 7 <= value <= 28
            and type(low) in (float, int) and type(high) in (float, int)
            and math.isfinite(low) and math.isfinite(high) and low <= value <= high)


def _base_tier(domain: str, device_class) -> str:
    """Policy tier of an entity type; security categories and cover door are T3 (§4)."""
    if security_category(domain, device_class) is not None or (domain, device_class) == ("cover", "door"):
        return "T3"
    rule = POLICY["domains"].get(domain)
    return rule["tier"] if rule else "T3"


# Platforms whose entities act on other entities: never a direct T1 target.
WRAPPER_PLATFORMS = frozenset({"switch_as_x", "group", "template", "universal"})


@callback
def live_tier(hass: HomeAssistant, entity_id: str) -> str:
    """The tier from the LIVE registry (§4): never lower than the policy tier.

    Wrappers, source switches and unregistered entities are T3. A T3
    sibling raises the device tier unless it is a recognized configuration or
    diagnostic entity from the same integration alongside a direct T1 target.
    """
    entities = er.async_get(hass)

    def device_class(eid: str, entry) -> Any:
        state = hass.states.get(eid)
        value = state.attributes.get("device_class") if state is not None else None
        if value is None and entry is not None:
            value = entry.device_class or entry.original_device_class
        return str(getattr(value, "value", value)) if value is not None else None

    entry = entities.async_get(entity_id)
    domain = entity_id.split(".", 1)[0]
    tier = _base_tier(domain, device_class(entity_id, entry))
    if tier == "T3" or entry is None:
        return "T3"  # No registry entry: a wrapper (YAML template, group) cannot be recognised.
    if entry.platform in WRAPPER_PLATFORMS or entity_id in _switch_as_x_sources(hass):
        return "T3"  # Acts on other entities (members, a switch, template actions).
    if entry.device_id:
        for other in er.async_entries_for_device(entities, entry.device_id,
                                                 include_disabled_entities=True):
            if _base_tier(other.domain, device_class(other.entity_id, other)) != "T3":
                continue
            if tier == "T1" and other.platform == entry.platform:
                if (other.domain in {"button", "number", "update"}
                        and other.entity_category in {"config", "diagnostic"}):
                    continue
                # Matter and ZHA expose power-on behaviour as a configuration select.
                if (other.domain == "select" and other.entity_category == "config"
                        and entry.platform in {"matter", "zha"} and entry.config_entry_id
                        and other.config_entry_id == entry.config_entry_id):
                    continue
            return "T3"
    return tier


def live_t1(hass: HomeAssistant, entity_id: str) -> bool:
    """wire 2.1.1 mask bit: in the registry, with a state, and live T1 right now."""
    if er.async_get(hass).async_get(entity_id) is None or hass.states.get(entity_id) is None:
        return False  # No registry entry: a wrapper could not be recognised.
    return live_tier(hass, entity_id) == "T1"


@callback
def _switch_as_x_sources(hass: HomeAssistant) -> set[str]:
    sources = set()
    entities = er.async_get(hass)
    for config_entry in hass.config_entries.async_entries("switch_as_x"):
        source = config_entry.options.get("entity_id")
        if isinstance(source, str):
            try:  # The option may hold a registry id instead of an entity id.
                sources.add(er.async_validate_entity_id(entities, source))
            except Exception:  # noqa: BLE001 - unknown id: keep the raw value
                sources.add(source)
    return sources


def watch_state(hass: HomeAssistant, ids: Collection[str], changed: Callable[[], None],
                *, state_only: bool = False) -> Callable[[], None]:
    """Wake only for the selected entities. Attribute changes matter for command confirmation."""
    @callback
    def on_change(event) -> None:
        old, new = event.data["old_state"], event.data["new_state"]
        if not state_only or old is None or new is None or old.state != new.state:
            changed()

    return async_track_state_change_event(hass, ids, on_change)


async def call_service(hass: HomeAssistant, domain: str, service: str, data: dict, *,
                       context: Context | None = None) -> None:
    """One T1 service call, blocking until Home Assistant handled it; raises on refusal."""
    service_data = {k: v for k, v in data.items() if k != "entity_id"}
    await hass.services.async_call(domain, service, service_data, blocking=True,
                                   context=context if context is not None else Context(), target={"entity_id": list(data["entity_id"])})


ISSUE_SEVERITY = {
    ISSUE_PAIRING_NOT_CONFIRMED: "warning",
    ISSUE_CONNECTION_REVOKED: "error",
    ISSUE_HA_VERSION_UNSUPPORTED: "warning",
    ISSUE_SCOPE_REQUIRES_REPAIR: "warning",
    ISSUE_SCOPE_WIDENED: "warning",
    ISSUE_CONNECTION_CONFLICT: "error",
    ISSUE_CONSENT_RENEWAL: "warning",
    ISSUE_MANAGED_AUTOMATION_REVIEW: "warning",
}


class IssueTracker:
    """Repairs for one entry; avoids re-creating unchanged issues every poll."""

    def __init__(self, hass: HomeAssistant, entry_id: str, title: str,
                 server_url: str | None = None) -> None:
        self.server_url = server_url
        self.hass, self.entry_id, self.title = hass, entry_id, title
        self.active: set[str] = set()

    def issue_key(self, issue: str) -> str:
        return f"{issue}_{self.entry_id}"

    @callback
    def set(self, issue: str, active: bool, variant: str | None = None) -> None:
        if active == (issue in self.active):
            return
        if active:
            severity = ir.IssueSeverity(ISSUE_SEVERITY.get(issue, "warning"))
            key = f"{issue}_{variant}" if variant else issue
            ir.async_create_issue(self.hass, DOMAIN, self.issue_key(issue), is_fixable=False,
                                  severity=severity, translation_key=key,
                                  learn_more_url=(f"{self.server_url}/my-home"
                                                  if self.server_url else None),
                                  translation_placeholders={
                                      "title": self.title,
                                      "url": f"{self.server_url or ''}/my-home"})
            self.active.add(issue)
        else:
            ir.async_delete_issue(self.hass, DOMAIN, self.issue_key(issue))
            self.active.discard(issue)

    @callback
    def clear_all(self) -> None:
        for issue in ISSUE_SEVERITY:
            ir.async_delete_issue(self.hass, DOMAIN, self.issue_key(issue))
        self.active.clear()


def snapshot_of(state: dict) -> dict:
    """Detached copy for Store writes (serialised outside the event loop)."""
    return copy.deepcopy(state)

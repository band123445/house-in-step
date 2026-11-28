"""Home Assistant side of the config writer (S3.3b): the editor files, validation,
reload, registry and the Iconic Home label.

Facts from the lab (HA 2026.10.1, components/config/{view,automation,scene}.py):
- the editor stores automations.yaml / scenes.yaml (lists of objects with
  ``id``), YAML via homeassistant.util.yaml ``dump`` / ``parse_yaml``, written
  with ``write_utf8_file_atomic``; an empty ``description`` and empty lists
  survive the round trip and times stay quoted strings;
- automations are validated with ``automation.config.async_validate_config_item``
  (raises), scenes with the scene ``PLATFORM_SCHEMA``;
- ``automation.reload`` takes ``{"id": ...}``, ``scene.reload`` reloads all;
- registry entries: platform ``automation`` / ``homeassistant`` with the object
  id as unique id; deleting only the YAML entry leaves an orphan, so a removal
  also removes the registry entry.

Imports of Home Assistant internals stay inside the functions: they load only
when a config command runs.
"""
from __future__ import annotations

import os
from typing import Any

from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers import label_registry as lr

from . import ha_bridge
from .config_writer import ConfigPorts

FILES = {"automation": "automations.yaml", "scene": "scenes.yaml"}
PLATFORMS = {"automation": "automation", "scene": "homeassistant"}
LABEL = "Iconic Home"


@callback
def ready(hass: HomeAssistant, kind: str) -> bool:
    """The kind's integration is loaded and its editor file exists. Whether the file is
    actually included is proven after each write: without a registry entry for the
    object the previous file is restored (failed/not_found)."""
    return kind in hass.config.components and os.path.isfile(hass.config.path(FILES[kind]))


def _read(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except FileNotFoundError:
        return None


async def read_text(hass: HomeAssistant, kind: str) -> str | None:
    return await hass.async_add_executor_job(_read, hass.config.path(FILES[kind]))


def parse(text: str) -> Any:
    from homeassistant.util.yaml import parse_yaml
    return parse_yaml(text)


def dump(entries: list) -> str:
    from homeassistant.util.yaml import dump as yaml_dump
    return yaml_dump(entries)


async def write_text(hass: HomeAssistant, kind: str, text: str) -> None:
    from homeassistant.util.file import write_utf8_file_atomic
    await hass.async_add_executor_job(write_utf8_file_atomic, hass.config.path(FILES[kind]), text)


async def validate(hass: HomeAssistant, kind: str, object_id: str, config: dict) -> None:
    if kind == "automation":
        from homeassistant.components.automation.config import async_validate_config_item
        if await async_validate_config_item(hass, object_id, config) is None:
            raise ValueError("Home Assistant did not accept this automation.")
    else:
        from homeassistant.components.scene import PLATFORM_SCHEMA
        PLATFORM_SCHEMA(config)


async def reload(hass: HomeAssistant, kind: str, object_id: str) -> None:
    data = {"id": object_id} if kind == "automation" else {}
    await hass.services.async_call(kind, "reload", data, blocking=True)


@callback
def entity_for(hass: HomeAssistant, kind: str, object_id: str) -> str | None:
    return er.async_get(hass).async_get_entity_id(kind, PLATFORMS[kind], object_id)


@callback
def label(hass: HomeAssistant, entity_id: str) -> None:
    labels = lr.async_get(hass)
    # Preserve existing Home Assistant label IDs across upgrades.
    entry = (
        labels.async_get_label_by_name(LABEL)
        or labels.async_get_label_by_name("House in Step")
        or labels.async_get_label_by_name("HelpDraft")
    )
    if entry is None:
        entry = labels.async_create(LABEL, icon="mdi:home-heart")
    entities = er.async_get(hass)
    current = entities.async_get(entity_id)
    if current is not None and entry.label_id not in current.labels:
        entities.async_update_entity(entity_id, labels=set(current.labels) | {entry.label_id})


@callback
def remove_entity(hass: HomeAssistant, entity_id: str) -> None:
    entities = er.async_get(hass)
    if entities.async_get(entity_id) is not None:
        entities.async_remove(entity_id)


def make_ports(hass: HomeAssistant, backup_store) -> ConfigPorts:
    """``backup_store`` keeps the previous content of each file (one per kind)."""
    backups: dict = {}

    async def backup(kind: str, text: str | None) -> None:
        if not backups:
            backups.update(await backup_store.async_load() or {})
        backups[kind] = {"file": FILES[kind], "content": text}
        await backup_store.async_save(dict(backups))

    return ConfigPorts(
        ready=lambda kind: ready(hass, kind),
        read_text=lambda kind: read_text(hass, kind),
        parse=parse,
        dump=dump,
        write_text=lambda kind, text: write_text(hass, kind, text),
        backup=backup,
        validate=lambda kind, object_id, config: validate(hass, kind, object_id, config),
        reload=lambda kind, object_id: reload(hass, kind, object_id),
        entity_for=lambda kind, object_id: entity_for(hass, kind, object_id),
        label=lambda entity_id: label(hass, entity_id),
        remove_entity=lambda entity_id: remove_entity(hass, entity_id),
        logbook=lambda message, entity_id: ha_bridge.logbook(hass, message, entity_id),
        automation_state=lambda entity_id: state.state if (state := hass.states.get(entity_id)) is not None
            and state.state in ("on", "off") else None,
    )

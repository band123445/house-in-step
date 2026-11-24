"""House in Step: connect Home Assistant to your House in Step account.

Outbound-only. Read-only unless the local write policy (options:
``writes_enabled``) allows direct T1 commands and House in Step-managed automations
and scenes from My Home, which the local executor and config writer check and
perform. Disabling or removing the integration is the
local kill switch: the executor stops, the polling task is cancelled at once
and no request is started afterwards. Removal sends one signed withdrawal
notice and deletes the local key.
"""
from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from dataclasses import dataclass

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import ConfigEntryError
from homeassistant.helpers.start import async_at_started
from homeassistant.helpers.storage import Store

from . import ha_bridge, ha_config
from . import protocol_v2 as v2
from .client import ConnectorClient, TransportError
from .config_writer import CONFIG_CAPABILITIES, ConfigWriter
from .executor import Executor, ExecutorPorts, LocalPolicy
from .const import (
    CONF_SERVER_URL,
    CONF_INSTALLATION_ID,
    CONF_STORE_KEY,
    DISCONNECT_TIMEOUT,
    DOMAIN,
    STATE_SAVE_DELAY,
)
from .policy import Scope, compare_scope, policy_hash, shareable
from .protocol import Fault
from .runtime import Hooks, Runtime

_LOGGER = logging.getLogger(__name__)

SCOPE_CACHE_SECONDS = 60.0


@dataclass
class HelpDraftHomeData:
    store: Store
    client: ConnectorClient
    runtime: Runtime
    issues: ha_bridge.IssueTracker
    task: asyncio.Task | None = None


type HelpDraftHomeConfigEntry = ConfigEntry[HelpDraftHomeData]


async def async_setup_entry(hass: HomeAssistant, entry: HelpDraftHomeConfigEntry) -> bool:
    store = ha_bridge.make_store(hass, entry.data[CONF_STORE_KEY])
    state = await store.async_load()
    if not isinstance(state, dict) or state.get("installation_id") != entry.data[CONF_INSTALLATION_ID]:
        raise ConfigEntryError("The local pairing for this entry is missing; pair again.")
    issues = ha_bridge.IssueTracker(hass, entry.entry_id, entry.title,
                                    entry.data.get(CONF_SERVER_URL))
    issues.clear_all()  # Issues from a previous pairing or run are re-raised if still true.

    def persist(important: bool) -> None:
        if important:
            hass.async_create_task(store.async_save(ha_bridge.snapshot_of(state)),
                                   f"{DOMAIN} save state")
        else:
            store.async_delay_save(lambda: ha_bridge.snapshot_of(state), STATE_SAVE_DELAY)

    try:
        scope: Scope | None = Scope.from_options(entry.options)
    except Fault:
        scope = None  # Unreadable local policy: share nothing (see scope_relation).
    local = scope or Scope(frozenset(), frozenset())
    def allowed_ids() -> frozenset[str]:
        """Still in the local scope right now (registry and options), not only at pairing."""
        if scope is None:
            return frozenset()
        return frozenset(c.entity_id for c in shareable(ha_bridge.collect_candidates(hass), scope,
                                                        client.protocol))

    def control() -> dict:
        """wire 2.1.1 live T1 mask, recomputed for every status (an offer hint only)."""
        ids = allowed_ids()
        return {"t1": v2.control_mask(client.selected, state["security_opt_in"],
                                      lambda e: e in ids and ha_bridge.live_t1(hass, e))}

    def allowed(entity_id: str) -> bool:
        return entity_id in allowed_ids()

    config_writer = ConfigWriter(
        ha_config.make_ports(hass, ha_bridge.make_store(
            hass, f"{entry.data[CONF_STORE_KEY]}.config_backup")),
        selection=frozenset(), allowed=allowed,  # The consented selection is set below.
        live_tier=lambda entity_id: ha_bridge.live_tier(hass, entity_id),
        max_tier=local.max_tier, objects=state.setdefault("config_objects", {}),
        locks=hass.data.setdefault(f"{DOMAIN}_config_locks", {}))  # Per file, across entries.
    def capabilities_now() -> list[str]:
        """Kill switch: writes off, no config.*; on, config.* once both editor files are loaded."""
        if local.writes_enabled and config_writer.capable():
            return sorted(set(local.capabilities) | set(CONFIG_CAPABILITIES))
        return list(local.capabilities)

    capabilities = capabilities_now()
    try:
        client = ConnectorClient(
            state, ha_bridge.make_transport(hass), on_change=persist,
            policy_hash=policy_hash(local),
            connector=await ha_bridge.async_connector_info(hass, capabilities),
            control=control)
    except Fault as fault:
        raise ConfigEntryError("The local pairing key is unusable; pair again.") from fault

    scope_cache: dict = {"at": -SCOPE_CACHE_SECONDS, "relation": "same"}

    def scope_relation() -> str:
        now = time.monotonic()
        if now - scope_cache["at"] >= SCOPE_CACHE_SECONDS:
            if scope is None:
                relation = "narrowed"
            else:
                relation = compare_scope(client.selected, ha_bridge.collect_candidates(hass),
                                         scope, client.protocol, state.get("declined") or ())
            scope_cache.update(at=now, relation=relation)
        return scope_cache["relation"]

    hooks = Hooks(
        read_states=lambda ids: ha_bridge.read_states(hass, ids),
        read_config=lambda: ha_bridge.read_config(hass),
        scope_relation=scope_relation,
        set_issue=issues.set,
        logbook=lambda message: ha_bridge.logbook(hass, message),
        persist=persist,
        read_home_view=lambda ids: ha_bridge.collect_home_view(hass, ids),
    )
    config_writer.selection = frozenset(item["entity_id"] for item in client.selected)
    executor = Executor(
        LocalPolicy(selection=frozenset(item["entity_id"] for item in client.selected),
                    allowed=allowed, writes_enabled=local.writes_enabled,
                    max_tier=local.max_tier),
        ExecutorPorts(
            call_service=lambda domain, service, data: ha_bridge.call_service(
                hass, domain, service, data),
            read_state=lambda entity_id: ha_bridge.read_raw_state(hass, entity_id),
            live_tier=lambda entity_id: ha_bridge.live_tier(hass, entity_id),
            logbook=lambda message, entity_id: ha_bridge.logbook(hass, message, entity_id),
            persist=lambda: store.async_save(ha_bridge.snapshot_of(state))),
        state.setdefault("command_journal", {}), config=config_writer)
    await executor.recover_after_restart()
    runtime = Runtime(client, hooks, executor=executor if client.v2 else None)
    data = HelpDraftHomeData(store=store, client=client, runtime=runtime, issues=issues)
    entry.runtime_data = data
    entry.async_on_unload(entry.add_update_listener(_async_options_updated))

    @callback
    def refresh_capabilities(_hass: HomeAssistant) -> None:
        """Lab 2026-11-01: at boot the entry may start before automation/scene are loaded;
        once Home Assistant has started, report config.* if they are (next status)."""
        wanted = capabilities_now()
        if client.capabilities_refused or wanted == client.connector["capabilities"]:
            return
        client.connector = dict(client.connector, capabilities=wanted)
        runtime.reported = None  # The next loop sends the C2 status with the new list (any state),
        client.control_sent = None  # and the mask check resends it at once when active.
        runtime._mask_checked = None

    entry.async_on_unload(async_at_started(hass, refresh_capabilities))
    data.task = entry.async_create_background_task(hass, runtime.run(), f"{DOMAIN} runtime")
    return True


async def _async_options_updated(hass: HomeAssistant, entry: HelpDraftHomeConfigEntry) -> None:
    await hass.config_entries.async_reload(entry.entry_id)


async def async_unload_entry(hass: HomeAssistant, entry: HelpDraftHomeConfigEntry) -> bool:
    data: HelpDraftHomeData = entry.runtime_data
    data.runtime.stop()  # Kill switch: nothing new is sent from here on.
    if data.task is not None and not data.task.done():
        data.task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await data.task
    await data.store.async_save(ha_bridge.snapshot_of(data.client.state))
    return True


async def async_remove_entry(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Local owner withdrawal: one signed notice, then the key is deleted."""
    store = ha_bridge.make_store(hass, entry.data[CONF_STORE_KEY])
    state = await store.async_load()
    notified = False
    if (isinstance(state, dict) and state.get("installation_id")
            and state.get("pairing_state") in ("claimed", "locally_confirmed", "active")):
        try:
            try:
                scope = Scope.from_options(entry.options)
            except Fault:
                scope = Scope(frozenset(), frozenset())
            client = ConnectorClient(state, ha_bridge.make_transport(hass),
                                     policy_hash=policy_hash(scope),
                                     connector=await ha_bridge.async_connector_info(hass))
            client.stop()
            await client.disconnect(timeout=DISCONNECT_TIMEOUT)
            notified = True
        except (Fault, TransportError) as err:
            _LOGGER.info("House in Step was not notified of the removal (%s); the local key is "
                         "deleted anyway", getattr(err, "code", "offline"))
    await store.async_remove()
    ha_bridge.IssueTracker(hass, entry.entry_id, entry.title).clear_all()
    ha_bridge.logbook(hass, "House in Step was removed and its local key deleted. "
                      + ("House in Step confirmed the disconnection." if notified
                         else "House in Step could not be notified; end the connection in My Home."))

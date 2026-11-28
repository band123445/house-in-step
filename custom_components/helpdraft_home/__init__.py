"""Iconic Home: connect Home Assistant to your Iconic Home account.

Outbound-only. Read-only unless the local write policy (options:
``writes_enabled``) allows direct T1 commands and Iconic Home-managed automations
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

import aiohttp

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import ConfigEntryError
from homeassistant.helpers.start import async_at_started
from homeassistant.helpers.storage import Store
from homeassistant.helpers import config_validation as cv

from . import discovery, guardian, ha_bridge, ha_config
from . import protocol_v2 as v2
from .client import ConnectorClient, TransportError
from .config_writer import CONFIG_CAPABILITIES, RULE_STATE_CAPABILITY, ConfigWriter
from .light_settings import RGB_CAPABILITY, capability_record, supports as supports_light
from .executor import Executor, ExecutorPorts, LocalPolicy
from .const import (
    CONF_SERVER_URL,
    CONF_DISCOVER_SKIPPED,
    CONF_REALTIME_PILOT,
    CONF_INSTALLATION_ID,
    CONF_STORE_KEY,
    DISCONNECT_TIMEOUT,
    DOMAIN,
    ISSUE_MANAGED_AUTOMATION_REVIEW,
    STATE_SAVE_DELAY,
)
from .policy import Scope, compare_scope, policy_hash, shareable
from .protocol import Fault
from .runtime import Hooks, Runtime
from .realtime import RealtimeStream
from .services import ManagedBridge, async_setup_services
from .state_store import StateStore
from .managed_execution import CAPABILITY as MANUAL_PRIORITY_CAPABILITY

_LOGGER = logging.getLogger(__name__)
CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)

SCOPE_CACHE_SECONDS = 60.0
AUTOMATION_CHECK_SECONDS = 300.0


@dataclass
class HelpDraftHomeData:
    store: Store
    client: ConnectorClient
    runtime: Runtime
    issues: ha_bridge.IssueTracker
    manual: ManagedBridge | None = None
    saver: StateStore | None = None
    task: asyncio.Task | None = None
    automation_watch: asyncio.Task | None = None
    realtime_task: asyncio.Task | None = None


type HelpDraftHomeConfigEntry = ConfigEntry[HelpDraftHomeData]


async def async_setup(hass: HomeAssistant, _config: dict) -> bool:
    async_setup_services(hass)
    return True


async def async_setup_entry(hass: HomeAssistant, entry: HelpDraftHomeConfigEntry) -> bool:
    store = ha_bridge.make_store(hass, entry.data[CONF_STORE_KEY])
    state = await store.async_load()
    if not isinstance(state, dict) or state.get("installation_id") != entry.data[CONF_INSTALLATION_ID]:
        raise ConfigEntryError("The local pairing for this entry is missing; pair again.")
    issues = ha_bridge.IssueTracker(hass, entry.entry_id, entry.title,
                                    entry.data.get(CONF_SERVER_URL))
    issues.clear_all()  # Issues from a previous pairing or run are re-raised if still true.

    saver = StateStore(hass, store, state, STATE_SAVE_DELAY)
    persist = saver.schedule
    manual: ManagedBridge | None = None

    def manual_changed() -> None:
        data = getattr(entry, "runtime_data", None)
        if data is not None:
            data.runtime.wake_for_manual_priority()

    async def manual_report() -> dict:
        return await manual.guard.report()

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
        selected = v2.selection(client.selected, state["security_opt_in"])
        mask = v2.control_mask(selected, state["security_opt_in"],
                               lambda e: e in ids and ha_bridge.live_t1(hass, e))
        result = {"t1": mask}
        if RGB_CAPABILITY in client.connector["capabilities"]:
            records = []
            for index, (bit, item) in enumerate(zip(mask, selected, strict=True)):
                if bit == "1" and item["domain"] == "light":
                    capabilities = capability_record(index, ha_bridge.read_raw_state(hass, item["entity_id"]))
                    if capabilities is not None:
                        records.append(capabilities)
            result["lights"] = records
        return result

    def allowed(entity_id: str) -> bool:
        return entity_id in allowed_ids()

    config_writer = ConfigWriter(
        ha_config.make_ports(hass, ha_bridge.make_store(
            hass, f"{entry.data[CONF_STORE_KEY]}.config_backup")),
        selection=frozenset(), allowed=allowed,  # The consented selection is set below.
        live_tier=lambda entity_id: ha_bridge.live_tier(hass, entity_id),
        climate_allowed=lambda entity, action, value: ha_bridge.climate_allows(hass, entity, action, value),
        light_allowed=lambda entity, settings: supports_light(ha_bridge.read_raw_state(hass, entity), settings),
        max_tier=local.max_tier, objects=state.setdefault("config_objects", {}),
        locks=hass.data.setdefault(f"{DOMAIN}_config_locks", {}))  # Per file, across entries.
    def capabilities_now() -> list[str]:
        capabilities = set(local.capabilities)
        if local.writes_enabled:
            capabilities.add(RGB_CAPABILITY)
            if config_writer.capable():
                capabilities.update(CONFIG_CAPABILITIES)
                if config_writer.rule_state_capable():
                    capabilities.add(RULE_STATE_CAPABILITY)
                if manual is not None and manual.capable():
                    capabilities.add(MANUAL_PRIORITY_CAPABILITY)
                if getattr(getattr(hass.config, "units", None), "temperature_unit", None) == "°C":
                    capabilities.add("config.climate_celsius")
        return sorted(capabilities)

    capabilities = capabilities_now()
    try:
        client = ConnectorClient(
            state, ha_bridge.make_transport(hass), on_change=persist,
            policy_hash=policy_hash(local),
            connector=await ha_bridge.async_connector_info(hass, capabilities),
            control=control, manual_priority=manual_report)
    except Fault as fault:
        raise ConfigEntryError("The local pairing key is unusable; pair again.") from fault

    scope_cache: dict = {"at": -SCOPE_CACHE_SECONDS, "relation": "same"}
    discover_skipped = entry.options.get(CONF_DISCOVER_SKIPPED) is True

    def skipped() -> list[str]:
        return [] if discover_skipped else (state.get("declined") or [])

    def scope_relation() -> str:
        now = time.monotonic()
        if now - scope_cache["at"] >= SCOPE_CACHE_SECONDS:
            if scope is None:
                relation = "narrowed"
            else:
                relation = compare_scope(client.selected, ha_bridge.collect_candidates(hass),
                                         scope, client.protocol, skipped())
            scope_cache.update(at=now, relation=relation)
        return scope_cache["relation"]

    def discover() -> list[dict]:
        if scope is None:
            return []
        return discovery.candidates(ha_bridge.collect_candidates(hass), scope,
                                    dict(ha_bridge.area_choices(hass)), client.selected,
                                    skipped())

    def read_live(selected: list[dict]) -> list[list[int | str]]:
        if scope is None:
            return []
        devices = [(index, item, v2.live_states_for(item)) for index, item in enumerate(selected)]
        ids = [item["entity_id"] for _, item, states in devices if states]
        allowed = {candidate.entity_id: candidate for candidate in shareable(
            ha_bridge.collect_candidates(hass, ids), scope, client.protocol)}
        current = ha_bridge.read_states(hass, ids)
        values = []
        for index, item, states in devices:
            candidate = allowed.get(item["entity_id"])
            if candidate is None or candidate.device_class != item["device_class"]:
                continue
            value = current[candidate.entity_id].state
            values.append([index, value if value in states else "unknown"])
        return values

    async def persist_discovery() -> None:
        await saver.save()

    unwatch_live = None

    def clear_live_watch() -> None:
        nonlocal unwatch_live
        if unwatch_live is not None:
            unwatch_live()
            unwatch_live = None

    def watch_live_selection() -> None:
        nonlocal unwatch_live
        clear_live_watch()
        ids = [item["entity_id"] for item in client.selected if v2.live_states_for(item)]
        if ids and client.v2:
            unwatch_live = ha_bridge.watch_state(hass, ids, runtime.wake_for_device_change, state_only=True)

    def selection_changed() -> None:
        if manual is not None:
            manual.guard.invalidate()
        ids = frozenset(item["entity_id"] for item in client.selected)
        config_writer.selection = ids
        executor.policy.selection = ids
        scope_cache["at"] = -SCOPE_CACHE_SECONDS
        watch_live_selection()

    hooks = Hooks(
        read_states=lambda ids: ha_bridge.read_states(hass, ids),
        read_config=lambda: ha_bridge.read_config(hass),
        scope_relation=scope_relation,
        set_issue=issues.set,
        logbook=lambda message: ha_bridge.logbook(hass, message),
        persist=persist,
        read_home_view=lambda ids: ha_bridge.collect_home_view(hass, ids),
        discover=discover,
        persist_discovery=persist_discovery,
        selection_changed=selection_changed,
        read_live=read_live,
        guardian_execute=lambda directive: guardian.async_execute_guardian_directive(
            hass, entry.entry_id, directive
        ),
        observer_collect=lambda: guardian.async_collect_observer_status(
            hass, str(entry.data.get(CONF_INSTALLATION_ID) or "")
        ),
    )
    config_writer.selection = frozenset(item["entity_id"] for item in client.selected)
    manual = ManagedBridge(
        hass, entry.entry_id, state, config_writer, persist=saver.save,
        selected=lambda: [item["entity_id"] for item in v2.selection(client.selected, state["security_opt_in"])],
        allowed_running=lambda: (local.writes_enabled and client.v2 and not client.stopped
                                 and state["pairing_state"] == "active"),
        changed=manual_changed)
    saver.failed = manual.guard.fail
    manual.attach()
    executor = Executor(
        LocalPolicy(selection=frozenset(item["entity_id"] for item in client.selected),
                    allowed=allowed, writes_enabled=local.writes_enabled,
                    max_tier=local.max_tier),
        ExecutorPorts(
            call_service=manual.manual_call,
            read_state=lambda entity_id: ha_bridge.read_raw_state(hass, entity_id),
            live_tier=lambda entity_id: ha_bridge.live_tier(hass, entity_id),
            logbook=lambda message, entity_id: ha_bridge.logbook(hass, message, entity_id),
            persist=saver.save,
            watch_state=lambda ids, changed: ha_bridge.watch_state(hass, ids, changed),
            manual_intent=manual.guard.manual_intent),
        state.setdefault("command_journal", {}), config=config_writer)
    await executor.recover_after_restart()
    runtime = Runtime(client, hooks, executor=executor if client.v2 else None)
    data = HelpDraftHomeData(store=store, client=client, runtime=runtime, issues=issues,
                             manual=manual, saver=saver)
    entry.runtime_data = data
    watch_live_selection()
    entry.async_on_unload(clear_live_watch)
    entry.async_on_unload(entry.add_update_listener(_async_options_updated))

    def automation_enabled(entity_id: str) -> bool:
        state = hass.states.get(entity_id)
        return state is not None and state.state == "on"

    async def watch_managed_automations() -> None:
        while not runtime.stopped:
            review = await config_writer.automation_review_required(automation_enabled)
            await manual.guard.refresh()
            issues.set(ISSUE_MANAGED_AUTOMATION_REVIEW, review or manual.guard.fault)
            await asyncio.sleep(AUTOMATION_CHECK_SECONDS)

    @callback
    def at_started(_hass: HomeAssistant) -> None:
        """Check managed rules and refresh capabilities once automation and scene are loaded."""
        if data.automation_watch is None and not runtime.stopped:
            data.automation_watch = entry.async_create_background_task(
                hass, watch_managed_automations(), f"{DOMAIN} managed automation watch"
            )
        wanted = capabilities_now()
        if client.capabilities_refused or wanted == client.connector["capabilities"]:
            return
        client.connector = dict(client.connector, capabilities=wanted)
        runtime.reported = None  # The next loop sends the C2 status with the new list (any state),
        client.control_sent = None  # and the mask check resends it at once when active.
        runtime._mask_checked = None

    entry.async_on_unload(async_at_started(hass, at_started))
    data.task = entry.async_create_background_task(hass, runtime.run(), f"{DOMAIN} runtime")
    if client.v2 and entry.options.get(CONF_REALTIME_PILOT) is True:
        data.realtime_task = entry.async_create_background_task(
            hass, _run_realtime(client, runtime, executor), f"{DOMAIN} realtime")
    return True


async def _run_realtime(client: ConnectorClient, runtime: Runtime, executor: Executor) -> None:
    fields = ("installation_id", "generation", "selection_revision", "selection_hash")
    delay = 1
    while not runtime.stopped and client.state["pairing_state"] != "revoked":
        if client.state["pairing_state"] != "active":
            await asyncio.sleep(1)
            continue
        bound = {name: client.state[name] for name in fields}

        def still_bound() -> bool:
            return (not runtime.stopped and client.state["pairing_state"] == "active"
                    and all(client.state.get(name) == value for name, value in bound.items()))

        started = time.monotonic()
        try:
            await RealtimeStream(
                url=RealtimeStream.public_url(client.state["server_url"]),
                binding=bound, signer=client.signer, executor=executor,
                binding_current=still_bound, watch_state=executor.ports.watch_state,
            ).serve()
        except (Fault, TimeoutError, OSError, aiohttp.ClientError, ExceptionGroup) as error:
            _LOGGER.debug("Iconic Home realtime reconnect (%s)", type(error).__name__)
        if time.monotonic() - started >= 15:
            delay = 1
        await asyncio.sleep(delay)
        delay = min(10, delay * 2)


async def _async_options_updated(hass: HomeAssistant, entry: HelpDraftHomeConfigEntry) -> None:
    await hass.config_entries.async_reload(entry.entry_id)


async def async_unload_entry(hass: HomeAssistant, entry: HelpDraftHomeConfigEntry) -> bool:
    data: HelpDraftHomeData = entry.runtime_data
    if data.manual is not None:
        data.manual.detach()  # Close every queued/delayed managed effect before any await.
    data.runtime.stop()  # Kill switch: nothing new is sent from here on.
    for task in (data.realtime_task, data.automation_watch, data.task):
        if task is not None and not task.done():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
    if data.manual is not None and data.manual._save_task is not None:
        with contextlib.suppress(asyncio.CancelledError):
            await data.manual._save_task
    if data.saver is not None:
        await data.saver.close()
    else:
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
            _LOGGER.info("Iconic Home was not notified of the removal (%s); the local key is "
                         "deleted anyway", getattr(err, "code", "offline"))
    await store.async_remove()
    ha_bridge.IssueTracker(hass, entry.entry_id, entry.title).clear_all()
    ha_bridge.logbook(hass, "Iconic Home was removed and its local key deleted. "
                      + ("Iconic Home confirmed the disconnection." if notified
                         else "Iconic Home could not be notified; end the connection in My Home."))

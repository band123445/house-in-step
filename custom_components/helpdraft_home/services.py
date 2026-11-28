"""Native HA provenance and the fixed Iconic Home managed_step service.

Qualified against Home Assistant 2026.10.1. The read-only Script._runs boundary is
version gated: event names, context IDs, a parent context and caller-supplied
service data are not authority. No AutomationEntity or Script is monkey-patched.
"""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass

import voluptuous as vol

from homeassistant.core import Context, callback
from homeassistant.const import __version__ as HA_VERSION

from . import ha_bridge, ha_config
from .const import DOMAIN
from .guardian import GUARDIAN_SERVICE, async_scan_and_repair
from .managed_execution import HEX64, OBJECT_ID, SERVICE, digest, binding_of
from .manual_priority import GuardRefusal, ManualPriority, Run

DATA_BRIDGES = DOMAIN + "_manual_bridges"
DATA_SERVICE = DOMAIN + "_managed_step_registered"
QUALIFIED_HA = frozenset({"2026.10.1"})
MAX_CONTEXTS = 4096
CONTEXT_SECONDS = 120.0

SERVICE_SCHEMA = vol.Schema({
    vol.Required("object_id"): vol.All(str, vol.Match(r"^helpdraft_[a-f0-9]{32}$")),
    vol.Required("execution_plan_sha256"): vol.All(str, vol.Match(r"^[a-f0-9]{64}$")),
    vol.Required("step_id"): vol.All(str, vol.Match(r"^(?:b[0-9]{1,2}\.)?a[0-9]{1,2}$")),
}, extra=vol.PREVENT_EXTRA)

# Only actuator intent-bearing fields, never ambient temperature, presence,
# media position, power readings, last_changed or arbitrary device attributes.
INTENT_FIELDS = {
    "light": ("brightness", "color_temp_kelvin", "color_mode", "rgb_color", "hs_color", "xy_color"),
    "fan": ("percentage", "preset_mode", "direction", "oscillating"),
    "media_player": ("volume_level", "is_volume_muted", "source", "media_content_id"),
    "climate": ("temperature", "target_temp_low", "target_temp_high", "preset_mode"),
    "cover": ("current_position", "current_tilt_position"),
}


@dataclass(frozen=True)
class NativeProof:
    entity: object
    script: object
    run: object


@callback
def async_setup_services(hass) -> None:
    """Global setup, so a service never disappears/reappears on one entry reload."""
    if hass.data.get(DATA_SERVICE):
        return
    if hass.services.has_service(DOMAIN, SERVICE):
        raise GuardRefusal()  # Do not replace a handler whose provenance is unknown.
    hass.data.setdefault(DATA_BRIDGES, {})

    async def managed_step(call) -> None:
        from homeassistant.exceptions import ServiceValidationError
        try:
            data = SERVICE_SCHEMA(dict(call.data))
            owners = [bridge for bridge in hass.data.get(DATA_BRIDGES, {}).values()
                      if "automation:" + data["object_id"] in bridge.writer.objects]
            if len(owners) != 1:
                raise GuardRefusal()
            await owners[0].step(data, call.context)
        except (GuardRefusal, vol.Invalid):
            raise ServiceValidationError("iconic_home_managed_step_refused") from None

    hass.services.async_register(DOMAIN, SERVICE, managed_step, schema=SERVICE_SCHEMA)

    guardian_schema = vol.Schema({
        vol.Optional("auto_apply", default=True): bool,
        vol.Optional("reload_failed", default=True): bool,
    }, extra=vol.PREVENT_EXTRA)

    async def guardian_repair(call) -> None:
        data = guardian_schema(dict(call.data))
        await async_scan_and_repair(
            hass,
            auto_apply=bool(data.get("auto_apply", True)),
            reload_failed=bool(data.get("reload_failed", True)),
        )

    if not hass.services.has_service(DOMAIN, GUARDIAN_SERVICE):
        hass.services.async_register(DOMAIN, GUARDIAN_SERVICE, guardian_repair, schema=guardian_schema)
    hass.data[DATA_SERVICE] = True


class ManagedBridge:
    def __init__(self, hass, entry_id: str, state: dict, writer, *, persist,
                 selected, allowed_running, changed=lambda: None,
                 wall=time.time, monotonic=time.monotonic) -> None:
        self.hass, self.entry_id, self.state, self.writer = hass, entry_id, state, writer
        self.allowed_running, self.selected = allowed_running, selected
        self._contexts: dict[int, tuple[object, frozenset, float]] = {}
        self._unsub: list = []
        self._save_task = None
        self.guard = ManualPriority(
            state=state, writer=writer, binding=lambda: binding_of(state),
            selected=selected, local_ready=self.ready, prove_rule=self.prove_rule,
            prove_run=self.prove_run, persist=persist, changed=changed,
            wall=wall, monotonic=monotonic,
        )
        writer.manual_binding = lambda: binding_of(state)
        writer.manual_capable = self.capable
        writer.manual_changed = self.guard.invalidate
        writer.manual_settled = self.guard.refresh

    def supported(self) -> bool:
        if HA_VERSION not in QUALIFIED_HA:
            return False
        try:
            from homeassistant.helpers.script import Script
            from homeassistant.components.automation import AutomationEntity
            return (hasattr(Script, "async_run") and hasattr(AutomationEntity, "async_trigger")
                    and hasattr(self.hass.bus, "async_listen"))
        except (ImportError, AttributeError):
            return False

    def capable(self) -> bool:
        return (self.supported() and not self.guard.fault and self.guard.running
                and bool(self.hass.data.get(DATA_SERVICE)) and self.writer.capable())

    def ready(self) -> bool:
        return self.capable() and self.allowed_running()

    def _entity(self, rule: dict):
        from homeassistant.components.automation import AutomationEntity, DATA_COMPONENT
        from homeassistant.helpers.script import Script
        component = self.hass.data.get(DATA_COMPONENT)
        entity = component.get_entity(rule["entity_id"]) if component is not None else None
        if (not isinstance(entity, AutomationEntity)
                or not isinstance(entity.action_script, Script)
                or not isinstance(entity.action_script._runs, list)
                or digest(entity.raw_config) != rule["version"]
                or entity.unique_id != rule["execution"]["source"]["id"]
                or ha_config.entity_for(self.hass, "automation", entity.unique_id) != rule["entity_id"]):
            raise GuardRefusal()
        return entity

    def prove_rule(self, rule: dict) -> bool:
        try:
            self._entity(rule)
            return True
        except Exception:
            return False

    def prove_run(self, run: Run) -> bool:
        try:
            proof = run.proof
            rule = self.guard.rules.get(run.object_id)
            if not isinstance(proof, NativeProof) or rule is None:
                return False
            entity = self._entity(rule)
            return (entity is proof.entity and entity.action_script is proof.script
                    and any(item is proof.run for item in proof.script._runs)
                    and proof.run._context is run.context)
        except Exception:
            return False

    @callback
    def attach(self) -> None:
        bridges = self.hass.data.setdefault(DATA_BRIDGES, {})
        if self.entry_id in bridges:
            raise GuardRefusal()
        bridges[self.entry_id] = self
        if self.supported():
            self._unsub = [
                self.hass.bus.async_listen("automation_triggered", self._started),
                self.hass.bus.async_listen("state_changed", self._state_changed),
                self.hass.bus.async_listen("call_service", self._service_called),
            ]

    @callback
    def detach(self) -> None:
        self.guard.stop()
        for unsub in self._unsub:
            unsub()
        self._unsub = []
        self.hass.data.get(DATA_BRIDGES, {}).pop(self.entry_id, None)
        self._contexts.clear()

    @callback
    def _started(self, event) -> None:
        entity_id = event.data.get("entity_id")
        for object_id, rule in list(self.guard.rules.items()):
            if rule["entity_id"] != entity_id:
                continue
            try:
                entity = self._entity(rule)
                script = entity.action_script
                runs = [run for run in script._runs if run._context is event.context]
                if len(runs) != 1:
                    return
                self.guard.capture(object_id, event.context, NativeProof(entity, script, runs[0]))
            except Exception:
                self.guard.invalidate()
            return

    def _remember(self, context, targets) -> None:
        now = time.monotonic()
        self._contexts = {key: value for key, value in self._contexts.items() if value[2] > now}
        if len(self._contexts) >= MAX_CONTEXTS and id(context) not in self._contexts:
            self.guard.fail()
            raise GuardRefusal()
        previous = self._contexts.get(id(context))
        remembered = previous[1] if previous is not None and previous[0] is context else frozenset()
        self._contexts[id(context)] = (context, remembered | frozenset(targets), now + CONTEXT_SECONDS)

    def _own_context(self, context, entity_id: str) -> bool:
        own = self._contexts.get(id(context))
        return (own is not None and own[0] is context and entity_id in own[1]
                and own[2] > time.monotonic())

    @callback
    def _intent(self, entities, cause: int) -> None:
        if self.guard.mark(entities, cause):
            if self._save_task is None or self._save_task.done():
                self._save_task = self.hass.async_create_task(self._flush(), "Iconic Home save local hold")

    @callback
    def _service_called(self, event) -> None:
        """Native intent is observable even when a requested value is already current.

        Resolve HA's own target grammar through its qualified read-only helper. Foreign
        scenes/scripts are observed at their real nested actuator calls, never expanded
        or executed by an arbitrary service adapter in this integration.
        """
        domain, data = event.data.get("domain"), event.data.get("service_data")
        if not isinstance(domain, str) or not isinstance(data, dict):
            return
        relevant = frozenset(entity for rule in self.guard.rules.values()
                             if rule["execution"]["policy"]["enabled"]
                             for entity in rule["closure"] if entity.split(".", 1)[0] == domain)
        if not relevant:
            return
        try:
            from homeassistant.helpers.target import TargetSelection, async_extract_referenced_entity_ids
            if data.get("entity_id") == "all":
                targets = relevant
            else:
                selected = async_extract_referenced_entity_ids(self.hass, TargetSelection(data))
                targets = relevant & (selected.referenced | selected.indirectly_referenced)
            targets = [entity for entity in targets if not self._own_context(event.context, entity)]
            if targets:
                self._intent(targets, 1 if getattr(event.context, "user_id", None) else 2)
        except Exception:
            # A broken native resolver cannot establish the claimed provenance boundary.
            self.guard.fail()

    @callback
    def _state_changed(self, event) -> None:
        entity_id = event.data.get("entity_id")
        if not isinstance(entity_id, str):
            return
        old, new = event.data.get("old_state"), event.data.get("new_state")
        if old is None or new is None:
            return  # An initial registry projection is not an observed manual change.
        if self._own_context(event.context, entity_id):
            return
        fields = INTENT_FIELDS.get(entity_id.split(".", 1)[0], ())
        if (old.state == new.state
                and all(old.attributes.get(key) == new.attributes.get(key) for key in fields)):
            return
        if old.state in ("unknown", "unavailable") or new.state in ("unknown", "unavailable"):
            return  # Availability is not evidence that a person chose a new setting.
        cause = 1 if getattr(event.context, "user_id", None) else 2
        self._intent([entity_id], cause)

    async def _flush(self) -> None:
        try:
            while self.guard.dirty and self.guard.running:
                await self.guard.flush()
        except GuardRefusal:
            pass  # The fixed fault is exposed by review_required; no payload is logged.

    async def manual_call(self, domain: str, service: str, data: dict) -> None:
        """Explicit native owner/panel/family command: preserve real fresh HA context."""
        targets = list(data["entity_id"])
        if domain == "scene":
            if len(targets) != 1:
                raise GuardRefusal()
            members = await self.writer.scene(targets[0])
            if members is None:
                raise GuardRefusal()
            targets = list(members)
        async with self.guard.effect_lock:
            if (not self.allowed_running() or any(entity not in self.writer.selection
                    or not self.writer.allowed(entity) or self.writer.live_tier(entity) != "T1"
                    for entity in targets)):
                raise GuardRefusal()
            context = Context()
            self._remember(context, targets)
            await ha_bridge.call_service(self.hass, domain, service, data, context=context)

    def _calls(self, execution: dict, step: dict) -> list[tuple[str, str, dict]]:
        service = step["action"]
        if service != "scene.turn_on":
            domain, action = service.split(".", 1)
            return [(domain, action, dict(step.get("data", {}), entity_id=[entity]))
                    for entity in step["target"]["entity_id"]]
        scene = next((item for item in execution["scenes"]
                      if item["entity_id"] == step["target"]["entity_id"]), None)
        if scene is None:
            raise GuardRefusal()
        calls = []
        for entity, target in sorted(scene["rendered"]["entities"].items()):
            domain, desired = entity.split(".", 1)[0], target["state"]
            data = {"entity_id": [entity]}
            if domain in ("light", "fan"):
                action = "turn_on" if desired == "on" else "turn_off"
                if desired == "on":
                    data.update({key: value for key, value in target.items() if key != "state"})
            elif domain == "media_player":
                action = {"on": "turn_on", "off": "turn_off", "playing": "media_play",
                          "paused": "media_pause", "idle": "media_stop"}.get(desired)
                if action is None:
                    raise GuardRefusal()
            else:
                raise GuardRefusal()
            calls.append((domain, action, data))
        return calls

    async def step(self, data: dict, context) -> None:
        """Resolve refs from verified local storage and guard EVERY physical dispatch."""
        object_id, plan_hash, step_id = (data[key] for key in
                                        ("object_id", "execution_plan_sha256", "step_id"))
        if not await self.guard.refresh():
            raise GuardRefusal()
        async with self.guard.effect_lock:
            run, step = self.guard.assert_run(object_id, plan_hash, step_id, context)
            execution = self.guard.rules[object_id]["execution"]
            calls = self._calls(execution, step)
            try:
                for domain, action, body in calls:
                    # A prior entity's service may await arbitrarily: re-prove file, policy,
                    # scene closure, binding, native run, epoch/hold and local scope again.
                    if not await self.guard.refresh():
                        raise GuardRefusal()
                    self.guard.assert_run(object_id, plan_hash, step_id, context)
                    entity = body["entity_id"][0]
                    if (entity not in run.closure or entity not in self.writer.selection
                            or not self.writer.allowed(entity)
                            or self.writer.live_tier(entity) not in ("T1", "T2")
                            or self.hass.states.get(entity) is None
                            or not self.hass.services.has_service(domain, action)):
                        raise GuardRefusal()
                    self._remember(context, [entity])
                    async with asyncio.timeout(10):
                        await ha_bridge.call_service(self.hass, domain, action, body, context=context)
                run.used.add(step_id)
            except BaseException:
                run.blocked = True  # No retry of a partial step or delayed remainder.
                raise

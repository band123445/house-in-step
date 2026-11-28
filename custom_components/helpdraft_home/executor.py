"""Local executor for direct T1 commands (STAGE3_ONE_COMMAND.md §4, §5, §10a)
and the entry point of ``config.*`` commands (S3.3b, config_writer.py).

The server may ask for a change (``control.t1``); this module decides locally
and performs it through Home Assistant's service layer. All must pass:

1. the executor is running (unload/disable is the kill switch) and the local
   policy has ``writes_enabled`` on;
2. the command_id is new, or repeats with the same payload hash (answered from
   the journal); a started command without a receipt is reported
   ``failed/unknown_outcome`` and never run again; another hash is refused;
3. the service and its closed integer ``data`` are in the policy v2.1
   ``t1_services`` table, all entities are of the service's domain;
4. every entity is in the consented selection and still allowed by the local
   scope;
5. the tier derived from the LIVE registry is T1 (``tier_mismatch``).

The outcome is what Home Assistant shows afterwards, not the call status (a
template lock answers OK to a wrong PIN). Receipt records follow the policy
``receipt_attributes`` at the command's sharing level. Nothing here imports
Home Assistant; the HA glue injects the ports.

``scene.turn_on`` (S3.3b-3) activates a Iconic Home scene this connector wrote:
points 4 and 5 apply to its members, which the receipt lists and which are
observed against the scene's own targets; Undo restores them.

``config.apply``, ``config.rollback`` and ``config.remove`` share the journal,
the kill switch and ``writes_enabled`` (points 1 and 2); the config writer
decides the rest and reports the object instead of entity records.
"""
from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import math
import logging
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Mapping

from .config_writer import ConfigWriter
from .light_settings import matching_color, supports as supports_light, valid_rgb
from .protocol_v2 import POLICY_21, RECORD_STATE

_LOGGER = logging.getLogger(__name__)
JOURNAL_TTL = 24 * 3600
JOURNAL_MAX = 1000
OBSERVE_ATTEMPTS = 10
OBSERVE_EVERY = 0.2
CALL_TIMEOUT = 10.0
TIER_ORDER = {"T0": 0, "T1": 1, "T2": 2, "T3": 3}
LIMITS = POLICY_21["limits"]
T1_SERVICES: dict[str, dict] = POLICY_21["t1_services"]
NO_UNDO_DOMAINS = frozenset(POLICY_21["no_undo_domains"])
RECEIPT_ATTRIBUTES: dict[str, dict] = POLICY_21["receipt_attributes"]
# Raw attributes kept from Home Assistant (JSON-safe) and compared for Undo.
RAW_ATTRIBUTES = ("brightness", "color_temp_kelvin", "percentage", "volume_level", "is_volume_muted",
                  "color_mode", "rgb_color")
REQUIRED_DATA = {"media_player.volume_set": ("volume_pct",)}
UNDO_SLACK = 20  # s past the policy undo window (clock skew, poll cadence)
# Light modes whose state Undo can restore from the saved brightness, kelvin or RGB.
RESTORABLE_COLOR_MODES = (None, "onoff", "brightness", "color_temp")


def canonical_sha256(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=False).encode("utf-8")).hexdigest()


@dataclass
class ExecutorPorts:
    call_service: Callable[[str, str, dict], Awaitable[None]]  # data has "entity_id": [ids]
    read_state: Callable[[str], dict | None]   # {"entity_id","state","attributes": RAW_ATTRIBUTES}
    live_tier: Callable[[str], str]            # tier from the live registry (§4)
    logbook: Callable[[str, str | None], None]
    persist: Callable[[], Any]                 # save the journal now (awaited when awaitable)
    sleep: Callable[[float], Awaitable[None]] | None = None
    watch_state: Callable[[list[str], Callable[[], None]], Callable[[], None]] | None = None
    manual_intent: Callable[[list[str]], Awaitable[None]] | None = None


@dataclass
class LocalPolicy:
    selection: frozenset
    allowed: Callable[[str], bool]
    writes_enabled: bool = False
    max_tier: str = "T1"


def _number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def wire_record(record: Mapping | None, sharing_level: str) -> dict | None:
    """A receipt entity record: coarse state, attributes only at ``full`` (policy keys, integers)."""
    if record is None:
        return None
    state = record.get("state")
    if not isinstance(state, str) or not RECORD_STATE.fullmatch(state):
        state = "unknown"
    attributes: dict = {}
    if sharing_level == "full":
        raw = record.get("attributes") or {}
        values = {
            "brightness_pct": round(raw["brightness"] * 100 / 255) if _number(raw.get("brightness")) else None,
            "color_temp_kelvin": round(raw["color_temp_kelvin"]) if _number(raw.get("color_temp_kelvin")) else None,
            "percentage": round(raw["percentage"]) if _number(raw.get("percentage")) else None,
            "volume_pct": round(raw["volume_level"] * 100) if _number(raw.get("volume_level")) else None,
            "is_volume_muted": raw.get("is_volume_muted"),
        }
        for key, rule in RECEIPT_ATTRIBUTES.get(record["entity_id"].split(".", 1)[0], {}).items():
            value = values.get(key)
            if rule == "bool":
                if type(value) is bool:
                    attributes[key] = value
            elif type(value) is int and rule[0] <= value <= rule[1]:
                attributes[key] = value
    return {"entity_id": record["entity_id"], "state": state, "attributes": attributes}


def _bounded(rule: Mapping, value) -> bool:
    if rule.get("type") == "rgb":
        return isinstance(value, list) and valid_rgb(value)
    return (rule.get("type") == "integer" and type(value) is int
            and rule["minimum"] <= value <= rule["maximum"])


def expected(domain: str, service: str, data: Mapping):
    """Predicate on a raw state record: did the command take effect?"""
    attrs = lambda st: st.get("attributes") or {}  # noqa: E731
    if service == "turn_off":
        return lambda st: st.get("state") == "off"
    if domain == "light" and service == "turn_on":
        def light(st):
            a = attrs(st)
            if st.get("state") != "on":
                return False
            if "brightness_pct" in data and not (
                    _number(a.get("brightness"))
                    and abs(a["brightness"] * 100 / 255 - data["brightness_pct"]) <= 1.5):
                return False
            if "color_temp_kelvin" in data and not (
                    _number(a.get("color_temp_kelvin"))
                    and abs(a["color_temp_kelvin"] - data["color_temp_kelvin"])
                    <= max(50, data["color_temp_kelvin"] * 0.03)):
                return False
            return ("rgb_color" not in data
                    or matching_color(data["rgb_color"], a.get("rgb_color")))
        return light
    if domain == "fan" and service == "turn_on":
        if "percentage" in data:
            return lambda st: st.get("state") == "on" and attrs(st).get("percentage") == data["percentage"]
        return lambda st: st.get("state") == "on"
    if domain == "media_player":
        return {"media_play": lambda st: st.get("state") == "playing",
                "media_pause": lambda st: st.get("state") == "paused",
                "media_stop": lambda st: st.get("state") in ("idle", "off", "on", "standby"),
                "turn_on": lambda st: st.get("state") not in ("off", "unavailable", "unknown", None),
                "volume_set": lambda st: _number(attrs(st).get("volume_level")) and abs(
                    attrs(st)["volume_level"] - data.get("volume_pct", -900) / 100) <= 0.02,
                }.get(service)
    if domain == "vacuum":
        return {"start": lambda st: st.get("state") == "cleaning",
                "pause": lambda st: st.get("state") == "paused",
                "return_to_base": lambda st: st.get("state") in ("returning", "docked")}.get(service)
    return None


class Refusal(Exception):
    def __init__(self, result: str, code: str) -> None:
        super().__init__(code)
        self.result, self.code = result, code


class Executor:
    def __init__(self, policy: LocalPolicy, ports: ExecutorPorts, journal: dict, *,
                 wall: Callable[[], float] = time.time, config: ConfigWriter | None = None) -> None:
        self.policy = policy
        self.ports = ports
        self.journal = journal  # persisted: command_id -> entry
        self._execution = asyncio.Lock()
        self.wall = wall
        self.config = config    # None: every config command is refused (local_policy).
        self.running = True

    def stop(self) -> None:
        self.running = False

    # -- journal -----------------------------------------------------------
    async def recover_after_restart(self) -> None:
        """A command started before a restart has an unknown outcome: never re-run."""
        for entry in self.journal.values():
            if entry.get("receipt") is None:
                entry["receipt"] = (self._result("failed", "unknown_outcome") if entry.get("started")
                                    else self._result("refused", "local_policy"))
        self.prune()
        await self._save()

    async def _save(self) -> None:
        saved = self.ports.persist()
        if inspect.isawaitable(saved):
            await saved

    def prune(self) -> None:
        cutoff = self.wall() - JOURNAL_TTL
        for key in [k for k, e in self.journal.items() if e.get("at", 0) < cutoff]:
            del self.journal[key]
        if len(self.journal) > JOURNAL_MAX:
            for key in sorted(self.journal, key=lambda k: self.journal[k].get("at", 0))[
                    :len(self.journal) - JOURNAL_MAX]:
                del self.journal[key]

    def answered(self, command_id: str, payload_sha256: str) -> dict | None:
        """The journal receipt of a repeated command with the same hash, if any."""
        entry = self.journal.get(command_id)
        if entry is not None and entry["payload_sha256"] == payload_sha256:
            return entry.get("receipt")
        return None

    async def _finish(self, command_id: str, receipt: dict, extra: dict | None = None) -> dict:
        entry = self.journal[command_id]
        entry["receipt"] = receipt
        if extra:
            entry.update(extra)
        await self._save()
        return receipt

    # -- execution -----------------------------------------------------------
    async def execute(self, command: Mapping, timeout: float = CALL_TIMEOUT, *,
                      effect_budget: Callable[[], float] | None = None) -> dict:
        """One leased control.t1 command; returns the receipt core
        ``{result, code, executed_at, state_before, state_after}``. Never raises:
        an unexpected error is a receipt too, so the polling loop goes on.
        A caller may bound the start of a single service effect after journal persistence."""
        async with self._execution:
            try:
                return await self._execute(command, timeout, effect_budget)
            except Exception:  # noqa: BLE001
                _LOGGER.exception("Iconic Home could not handle a command")
                entry = self.journal.get(command.get("command_id"))
                receipt = (self._result("failed", "unknown_outcome") if entry and entry.get("started")
                           else self._result("refused", "local_policy"))
                if entry is not None and entry.get("receipt") is None:
                    entry["receipt"] = receipt
                    try:
                        await self._save()
                    except Exception:  # noqa: BLE001 - the receipt still goes out
                        pass
                return receipt

    async def _execute(self, command: Mapping, timeout: float,
                       effect_budget: Callable[[], float] | None) -> dict:
        command_id, payload = command["command_id"], command["payload"]
        sharing = command.get("sharing_level", "basic")
        digest = canonical_sha256(payload)
        if digest != command.get("payload_sha256"):
            return self._result("refused", "local_policy")  # The hash does not match its payload.
        entry = self.journal.get(command_id)
        if entry is not None:
            if entry["payload_sha256"] != digest:
                return self._result("refused", "local_policy")  # Same id, another payload.
            if entry.get("receipt") is not None:
                return entry["receipt"]
            return await self._finish(command_id, self._result(
                "failed", "unknown_outcome") if entry.get("started") else self._result(
                "refused", "local_policy"))
        self.prune()
        self.journal[command_id] = {"payload_sha256": digest, "at": self.wall(), "receipt": None}
        if command.get("action", "control.t1") != "control.t1":
            if effect_budget is not None:
                return await self._finish(command_id, self._result("refused", "local_policy"))
            return await self._finish(command_id, await self._config_command(command))
        try:
            if not self.running:
                raise Refusal("refused", "kill_switch")
            if not self.policy.writes_enabled or TIER_ORDER.get(self.policy.max_tier, 0) < 1:
                raise Refusal("refused", "local_policy")
            undo_of = payload.get("undo_of") if isinstance(payload, Mapping) else None
            scene = None
            if (undo_of is None and isinstance(payload, Mapping) and payload.get("service") == SCENE_SERVICE
                    and self.config is not None and isinstance(payload.get("entity_ids"), list)
                    and len(payload["entity_ids"]) == 1 and isinstance(payload["entity_ids"][0], str)):
                scene = await self.config.scene(payload["entity_ids"][0])  # As Home Assistant has it now.
            calls, entities, undo_of, *checks = (self._undo_plan(payload) if undo_of is not None
                                                 else self._plan(payload, scene))
        except Refusal as refusal:
            return await self._finish(command_id, self._result(refusal.result, refusal.code))
        if effect_budget is not None and len(calls) != 1:
            return await self._finish(command_id, self._result("refused", "local_policy"))
        if self.ports.manual_intent is not None:
            await self.ports.manual_intent(entities)  # Durable local priority, after dedup and policy.
        before = [self.ports.read_state(e) for e in entities]
        self.journal[command_id]["started"] = True
        await self._save()  # Durable "started" before any effect.
        executed_at = int(self.wall())
        try:
            for domain, service, data in calls:
                if effect_budget is None:
                    await asyncio.wait_for(self.ports.call_service(domain, service, data),
                                           timeout=max(0.5, timeout))
                    continue
                budget = min(timeout, effect_budget())
                if not self.running or not self.policy.writes_enabled or budget <= 0.5:
                    return await self._finish(command_id, self._result("refused", "local_policy"),
                                              {"started": False})
                async with asyncio.timeout(budget):
                    await self.ports.call_service(domain, service, data)
        except asyncio.TimeoutError:
            return await self._finish(command_id, self._ran("failed", "timeout", executed_at, before,
                                                      entities, sharing))
        except Exception as err:  # noqa: BLE001 - every Home Assistant refusal is ha_error
            self._log(f"could not run a command from My Home ({type(err).__name__})", entities)
            return await self._finish(command_id, self._ran("failed", "ha_error", executed_at, before,
                                                      entities, sharing))
        transition = max((d.get("transition", 0) for _, _, d in calls), default=0)
        after, observed = await self._observe(calls, entities, transition, checks[0] if checks else None)
        self._log("ran a command from My Home" + ("" if observed else
                                                   "; the expected state was not observed"),
                  entities)
        receipt = self._result("executed", None if observed else "not_observed", executed_at,
                               before, after, sharing)
        extra: dict = {}
        if undo_of is not None:
            self.journal[undo_of]["undone"] = True
        elif observed and (_reversible_members(before, scene) if payload["service"] == SCENE_SERVICE
                           else _reversible(payload["service"], before)):
            # Undo only for an observed change (agreed: no Undo after not_observed) that
            # the connector can restore completely.
            extra["undo"] = {"before": before, "after": after, "executed_at": executed_at}
        return await self._finish(command_id, receipt, extra)

    async def _config_command(self, command: Mapping) -> dict:
        """config.*: the kill switch and the write policy here, the rest in the writer."""
        if not self.running:
            return self._result("refused", "kill_switch")
        if not self.policy.writes_enabled or self.config is None:
            return self._result("refused", "local_policy")
        entry = self.journal[command["command_id"]]

        async def started() -> None:
            entry["started"] = True
            await self._save()

        return await self.config.run(command, started)

    def _ran(self, result, code, executed_at, before, entities, sharing) -> dict:
        after = [self.ports.read_state(e) for e in entities]
        return self._result(result, code, executed_at, before, after, sharing)

    @staticmethod
    def _result(result, code, executed_at=None, before=(), after=(), sharing="basic") -> dict:
        return {"result": result, "code": code, "executed_at": executed_at,
                "state_before": [r for r in (wire_record(b, sharing) for b in before) if r],
                "state_after": [r for r in (wire_record(a, sharing) for a in after) if r]}

    def _log(self, text: str, entities: list[str]) -> None:
        for entity in entities or [None]:
            self.ports.logbook(f"Iconic Home {text}.", entity)

    def _plan(self, payload, scene=None):
        if (not isinstance(payload, Mapping) or set(payload) != {"entity_ids", "service", "data"}
                or not isinstance(payload["data"], Mapping)
                or not isinstance(payload["entity_ids"], list)
                or not 1 <= len(payload["entity_ids"]) <= LIMITS["max_entities"]
                or not all(isinstance(e, str) and "." in e for e in payload["entity_ids"])
                or len(set(payload["entity_ids"])) != len(payload["entity_ids"])):
            raise Refusal("refused", "local_policy")
        entities, service, data = list(payload["entity_ids"]), payload["service"], dict(payload["data"])
        if service == SCENE_SERVICE:
            return self._scene_plan(entities, data, scene)
        rule = T1_SERVICES.get(service) if isinstance(service, str) else None
        if (rule is None or any(k not in rule or not _bounded(rule[k], v) for k, v in data.items())
                or any(k not in data for k in REQUIRED_DATA.get(service, ()))
                or {"rgb_color", "color_temp_kelvin"} <= data.keys()):
            raise Refusal("refused", "local_policy")  # Closed per service: no target keys either.
        domain, name = service.split(".", 1)
        if any(e.split(".", 1)[0] != domain for e in entities):
            raise Refusal("refused", "local_policy")
        self._check_entities(entities)
        states = [self.ports.read_state(e) for e in entities]
        if any(state is None for state in states):
            raise Refusal("failed", "not_found")
        if service == "light.turn_on" and data and not all(supports_light(state, data) for state in states):
            raise Refusal("refused", "unsupported_entity")
        if service == "media_player.volume_set":
            data = {"volume_level": data["volume_pct"] / 100}
        return [(domain, name, {"entity_id": entities, **data})], entities, None

    def _scene_plan(self, entities, data, targets):
        """S3.3b-3: activate a Iconic Home scene. Its members (not the scene) are checked like a
        tap, recorded in the receipt and observed against the scene's own targets."""
        if targets is None or len(entities) != 1 or data:
            raise Refusal("refused", "unsupported_entity")  # Not a scene this connector wrote.
        members = sorted(targets)
        self._check_entities(members)
        if any(self.ports.read_state(e) is None for e in members):
            raise Refusal("failed", "not_found")
        for member in members:
            if (member.startswith("light.") and targets[member].get("state") == "on"
                    and not supports_light(self.ports.read_state(member), targets[member])):
                raise Refusal("refused", "unsupported_entity")
        checks = [(m, _member_expected(m, targets[m])) for m in members]
        return [("scene", "turn_on", {"entity_id": entities})], members, None, checks

    def _check_entities(self, entities) -> None:
        for entity in entities:
            if entity not in self.policy.selection or not self.policy.allowed(entity):
                raise Refusal("refused", "unsupported_entity")
            if TIER_ORDER.get(self.ports.live_tier(entity), 3) > TIER_ORDER["T1"]:
                raise Refusal("refused", "tier_mismatch")

    def _undo_plan(self, payload):
        if set(payload) != {"undo_of"} or not isinstance(payload["undo_of"], str):
            raise Refusal("refused", "local_policy")
        original = self.journal.get(payload["undo_of"])
        if not original or "undo" not in original or original.get("undone"):
            raise Refusal("conflict", "not_found")
        if self.wall() > original["undo"]["executed_at"] + LIMITS["undo_seconds"] + UNDO_SLACK:
            raise Refusal("conflict", "local_policy")  # The local Undo window passed too.
        self._check_entities([b["entity_id"] for b in original["undo"]["before"]])
        calls = []
        for before, after in zip(original["undo"]["before"], original["undo"]["after"]):
            current = self.ports.read_state(before["entity_id"]) if before else None
            if current is None or after is None:
                raise Refusal("conflict", "not_found")
            if _coarse(current) != _coarse(after):
                raise Refusal("conflict", "version_mismatch")  # Something changed since.
            restore = _restore_calls(before)
            if not restore:
                raise Refusal("refused", "local_policy")
            calls.extend(restore)
        return calls, [b["entity_id"] for b in original["undo"]["before"]], payload["undo_of"]

    async def _observe(self, calls, entities, transition=0, checks=None):
        checks = list(checks or [])
        for domain, service, data in ([] if checks else calls):
            plain = {k: v for k, v in data.items() if k != "entity_id"}
            if "volume_level" in plain:
                plain = {"volume_pct": plain["volume_level"] * 100}
            if "brightness" in plain:  # Undo restores raw brightness.
                plain["brightness_pct"] = plain.pop("brightness") * 100 / 255
            checks.extend((e, expected(domain, service, plain)) for e in data["entity_id"])
        attempts = OBSERVE_ATTEMPTS + int(transition / OBSERVE_EVERY)  # Wait out a transition.

        def sample():
            after = [self.ports.read_state(e) for e in entities]
            states = dict(zip(entities, after))
            return after, all(p is not None and states.get(e) is not None and p(states[e]) for e, p in checks)

        if self.ports.watch_state is None:
            after, observed = sample()
            for _ in range(attempts - 1):
                if observed:
                    break
                await (self.ports.sleep or asyncio.sleep)(OBSERVE_EVERY)
                after, observed = sample()
            return after, observed

        loop = asyncio.get_running_loop()
        deadline = loop.time() + (attempts - 1) * OBSERVE_EVERY
        changed = asyncio.Event()
        unsubscribe = self.ports.watch_state(entities, changed.set)
        try:
            while True:
                changed.clear()
                after, observed = sample()
                remaining = deadline - loop.time()
                if observed or remaining <= 0:
                    return after, observed
                try:
                    await asyncio.wait_for(changed.wait(), timeout=remaining)
                except asyncio.TimeoutError:
                    return sample()
        finally:
            unsubscribe()


SCENE_SERVICE = "scene.turn_on"
SCENE_SERVICES = {("light", "on"): "turn_on", ("light", "off"): "turn_off", ("fan", "on"): "turn_on",
                  ("fan", "off"): "turn_off", ("media_player", "on"): "turn_on",
                  ("media_player", "off"): "turn_off", ("media_player", "playing"): "media_play",
                  ("media_player", "paused"): "media_pause"}


def _member_expected(entity: str, target: Mapping):
    """Predicate for one scene member: the state (and attributes) the scene sets."""
    domain, state = entity.split(".", 1)[0], target.get("state")
    if (domain, state) == ("media_player", "idle"):
        return lambda st: st.get("state") == "idle"
    service = SCENE_SERVICES.get((domain, state))
    data: dict = {}
    if state == "on":
        if isinstance(target.get("brightness"), int):
            data["brightness_pct"] = target["brightness"] * 100 / 255
        for key in ("color_temp_kelvin", "percentage"):
            if isinstance(target.get(key), int):
                data[key] = target[key]
        if valid_rgb(target.get("rgb_color")):
            data["rgb_color"] = target["rgb_color"]
    return (expected(domain, service, data) if service else None) or (lambda st: False)


def _reversible_members(before: list, targets: Mapping | None) -> bool:
    """Undo of a scene: every member's before-state is completely restorable."""
    if not before or any(b is None for b in before) or not targets:
        return False
    for b in before:
        domain = b["entity_id"].split(".", 1)[0]
        if domain in ("light", "fan"):
            if not _reversible(f"{domain}.turn_on", [b]):
                return False
        elif domain == "media_player":
            # Playback is restored only on a player the scene left on (volume, play/pause).
            if not (b["state"] == "off" or (
                    b["state"] in ("playing", "paused")
                    and (targets.get(b["entity_id"]) or {}).get("state") != "off"
                    and _number((b.get("attributes") or {}).get("volume_level")))):
                return False
        else:
            return False
    return True


def _reversible(service: str, before: list) -> bool:
    """Undo is offered only where the before-state can be restored completely."""
    domain, name = service.split(".", 1)
    if domain in NO_UNDO_DOMAINS or any(b is None for b in before):
        return False
    if domain == "light":
        return all(_restorable_light(b) for b in before)
    if domain == "fan":
        return all(b["state"] in ("on", "off") for b in before)
    if domain == "media_player":
        if name == "volume_set":
            return all(_number((b.get("attributes") or {}).get("volume_level")) for b in before)
        if name in ("media_play", "media_pause"):
            return all(b["state"] in ("playing", "paused") for b in before)
        return False  # stop, on, off: the earlier state cannot be restored exactly
    return False


def _restorable_light(record: Mapping) -> bool:
    if record["state"] == "off":
        return True
    if record["state"] != "on":
        return False
    attrs = record.get("attributes") or {}
    mode = attrs.get("color_mode")
    return (mode in RESTORABLE_COLOR_MODES
            or (mode in ("rgb", "hs", "xy") and valid_rgb(attrs.get("rgb_color"))))


def _coarse(record: Mapping) -> tuple:
    attrs = record.get("attributes") or {}
    return (record.get("state"), *(attrs.get(k) for k in RAW_ATTRIBUTES))


def _restore_calls(before: Mapping) -> list | None:
    entity, state = before["entity_id"], before.get("state")
    domain = entity.split(".", 1)[0]
    attrs = before.get("attributes") or {}
    if domain in ("light", "fan"):
        if state == "off":
            return [(domain, "turn_off", {"entity_id": [entity]})]
        if state != "on":
            return None
        data: dict = {"entity_id": [entity]}
        if domain == "light":
            if _number(attrs.get("brightness")):
                data["brightness"] = int(attrs["brightness"])
            if attrs.get("color_mode") in ("rgb", "hs", "xy") and valid_rgb(attrs.get("rgb_color")):
                data["rgb_color"] = list(attrs["rgb_color"])
            elif _number(attrs.get("color_temp_kelvin")):
                data["color_temp_kelvin"] = int(attrs["color_temp_kelvin"])
        elif _number(attrs.get("percentage")):
            data["percentage"] = int(attrs["percentage"])
        return [(domain, "turn_on", data)]
    if domain == "media_player":
        if state == "off":
            return [("media_player", "turn_off", {"entity_id": [entity]})]
        calls = []
        if _number(attrs.get("volume_level")):
            calls.append(("media_player", "volume_set",
                          {"entity_id": [entity], "volume_level": attrs["volume_level"]}))
        if state in ("playing", "paused"):
            calls.append(("media_player", "media_play" if state == "playing" else "media_pause",
                          {"entity_id": [entity]}))
        return calls or None
    return None  # vacuum: no Undo

"""Local writer for ha-home-model/2.1 ``config.*`` commands (S3.3b, STAGE3_ONE_COMMAND.md §7.3).

The server renders a native Home Assistant automation or scene (Hub
HomeConfigRenderer) and leases ``config.apply``, ``config.rollback`` or
``config.remove``; this module decides locally and writes it the way Home
Assistant's own editor does (automations.yaml / scenes.yaml, a list of objects
with ``id``). All must pass, independent of the server linter:

1. only Iconic Home-managed objects: ``helpdraft_`` + 32 hex, created by this
   connector and recorded in its store (the marker). A user's own object is
   never created over, changed or removed (``conflict/local_policy``);
2. the content is exactly the renderer's closed grammar (no templates,
   scripts, shell, REST or wrapper services; ``refused/lint``), every
   referenced entity is in the consented selection and the local scope
   (``unsupported_entity``), every service is within the command tier and every
   target or scene member is no higher than that tier in the LIVE registry
   (``tier_mismatch``; T3 never), and the command tier is within the local
   ``max_tier``;
3. the object's current version (canonical sha256 of the entry as stored, with
   its ``id``) equals ``base_version`` (null: it must not exist);
   ``config.rollback`` only to a version this connector wrote for that object;
4. Home Assistant validates the config before anything is written.

A write holds the per-file lock (shared by all entries), keeps the previous
file content in the connector's backup store, saves its intent with the
journal's "started" mark, swaps the file atomically, reloads and reads back;
a cancel cannot stop it halfway. If the reload or the read-back fails, or the
object's entity does not appear, the previous file is restored and reloaded;
if even that fails, no further write of that kind is made until Home
Assistant restarts. An interrupted write is settled from the file on the next command for
that object. A registry entity with the object's id that this connector never
made is a conflict, as is a file entry. The receipt reports the version
Home Assistant shows afterwards. Nothing here imports Home Assistant; the HA
glue (ha_config.py) injects the ports.
"""
from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Mapping

from .light_settings import valid_rgb
from .protocol_v2 import POLICY_21, private_ok

KINDS = ("automation", "scene")
CONFIG_ACTIONS = ("config.apply", "config.rollback", "config.remove")
CONFIG_CAPABILITIES = ("config.apply", "config.branches", "config.remove", "config.rollback")
RULE_STATE_CAPABILITY = "config.rule_state"
OBJECT_ID = re.compile(r"helpdraft_[0-9a-f]{32}")
HEX64 = re.compile(r"[a-f0-9]{64}")
ENTITY = re.compile(r"[a-z][a-z0-9_]*\.[a-z0-9_]{1,200}")
TIME = re.compile(r"(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d")
OFFSET = re.compile(r"-?\d{2}:[0-5]\d:[0-5]\d")
STATE_TOKEN = re.compile(r"[A-Za-z0-9_.-]{1,64}")
TEMPLATE = re.compile(r"\{\{|\{%|\{#")
HISTORY_MAX = 20     # versions this connector wrote, per object
MAX_BYTES = 16384    # HomeConfigRenderer::MAX_BYTES
ENTITY_WAIT = 10     # reads of the registry after a reload ...
ENTITY_EVERY = 0.2   # ... this many seconds apart
TIER_ORDER = {"T0": 0, "T1": 1, "T2": 2, "T3": 3}
LIMITS = POLICY_21["limits"]

# Hub Planner/AstV5::SERVICES without the direct-only volume_set: tier, data (int range or enum), required.
CONFIG_SERVICES: dict[str, tuple[str, dict, tuple]] = {
    "light.turn_on": ("T1", {"brightness_pct": (1, 100), "color_temp_kelvin": (2000, 6500),
                             "rgb_color": "rgb", "transition": (0, 10)}, ()),
    "light.turn_off": ("T1", {}, ()),
    "fan.turn_on": ("T1", {"percentage": (0, 100)}, ()),
    "fan.turn_off": ("T1", {}, ()),
    "media_player.media_play": ("T1", {}, ()),
    "media_player.media_pause": ("T1", {}, ()),
    "media_player.media_stop": ("T1", {}, ()),
    "media_player.turn_on": ("T1", {}, ()),
    "media_player.turn_off": ("T1", {}, ()),
    "vacuum.start": ("T1", {}, ()),
    "vacuum.pause": ("T1", {}, ()),
    "vacuum.return_to_base": ("T1", {}, ()),
    "climate.set_temperature": ("T2", {"temperature": (7, 28)}, ("temperature",)),
    "climate.set_hvac_mode": ("T2", {"hvac_mode": ["heat", "auto"]}, ("hvac_mode",)),
    "cover.open_cover": ("T2", {}, ()),
    "cover.close_cover": ("T2", {}, ()),
    "cover.set_cover_position": ("T2", {"position": (0, 100)}, ("position",)),
    "switch.turn_on": ("T2", {}, ()),
    "switch.turn_off": ("T2", {}, ()),
    "humidifier.set_humidity": ("T2", {"humidity": (30, 70)}, ("humidity",)),
}
# Hub AstV5::SCENE_MEMBERS as rendered (brightness_pct becomes brightness 0-255).
SCENE_MEMBERS: dict[str, tuple[tuple, dict]] = {
    "light": (("on", "off"), {"brightness": (1, 255), "color_temp_kelvin": (2000, 6500), "rgb_color": "rgb"}),
    "fan": (("on", "off"), {"percentage": (0, 100)}),
    "media_player": (("on", "off", "playing", "paused", "idle"), {}),
}
MODES = ("single", "restart", "queued", "parallel")
WEEKDAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
SUN_EVENTS = ("sunrise", "sunset")


def version_of(entry: Any) -> str:
    """sha256 of the canonical bytes (policy canonical_json), the same as control.t1."""
    return hashlib.sha256(json.dumps(entry, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=False).encode("utf-8")).hexdigest()


@dataclass
class ConfigPorts:
    """Home Assistant operations, injected (ha_config.py)."""

    ready: Callable[[str], bool]                           # the kind's file is loaded by HA
    read_text: Callable[[str], Awaitable[str | None]]      # file content (None: no file)
    parse: Callable[[str], Any]                            # YAML text -> list (raises)
    dump: Callable[[list], str]
    write_text: Callable[[str, str], Awaitable[None]]      # atomic replace
    backup: Callable[[str, str | None], Awaitable[None]]   # previous content, durably stored
    validate: Callable[[str, str, dict], Awaitable[None]]  # raises when invalid
    reload: Callable[[str, str], Awaitable[None]]          # (kind, object_id)
    entity_for: Callable[[str, str], str | None]           # registry entity of (kind, object_id)
    label: Callable[[str], None]                           # add the Iconic Home label
    remove_entity: Callable[[str], None]
    logbook: Callable[[str, str | None], None]
    sleep: Callable[[float], Awaitable[None]] | None = None
    automation_state: Callable[[str], str | None] | None = None  # live on/off after native reload


class Refusal(Exception):
    def __init__(self, result: str, code: str, validation: list | None = None) -> None:
        super().__init__(code)
        self.result, self.code, self.validation = result, code, validation or []


def _path(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.\[\]-]", "", text)[:200]


def _lint(path: str = "") -> Refusal:
    return Refusal("refused", "lint", [{"path": _path(path), "code": "invalid",
                                        "message": "Not in the Iconic Home config grammar."}])


def validation_items(err: BaseException) -> list[dict]:
    """Up to 20 {path, code, message} from a Home Assistant validation error (probatio or
    voluptuous Invalid, MultipleInvalid, HomeAssistantError). A message marked secret, or
    with text the server would refuse, is replaced by a neutral one."""
    errors = list(getattr(err, "errors", None) or [err])
    out = []
    for item in errors[:LIMITS["max_validation"]]:
        try:
            steps = list(getattr(item, "path", None) or [])
        except TypeError:
            steps = []
        path = _path("".join(f"[{s}]" if isinstance(s, int) else f".{s}" for s in steps).lstrip("."))
        message = getattr(item, "error_message", None) or getattr(item, "msg", None) or str(item)
        if getattr(item, "secret", False) is True or not isinstance(message, str):
            message = ""
        message = " ".join(message.split())[:LIMITS["validation_message_chars"]]
        if not message or not private_ok(message) or " " in message or " " in message:
            message = "Home Assistant refused this value."
        out.append({"path": path, "code": "invalid", "message": message})
    return out


# -- content: the renderer's closed grammar and the local scope ---------------------------------
def _exact(value, required: set, optional: set = frozenset(), path: str = "") -> dict:
    if (not isinstance(value, dict) or not required <= set(value)
            or not set(value) <= required | set(optional)):
        raise _lint(path)
    return value


def _int(value, low: int, high: int, path: str) -> int:
    if type(value) is not int or not low <= value <= high:
        raise _lint(path)
    return value


def _text(value, low: int, high: int, path: str) -> str:
    if (not isinstance(value, str) or not low <= len(value) <= high
            or " " in value or " " in value or not private_ok(value)):
        raise _lint(path)
    return value


def _token(value, path: str) -> str:
    if not isinstance(value, str) or not STATE_TOKEN.fullmatch(value):
        raise _lint(path)
    return value


def _entity(value, path: str) -> str:
    if not isinstance(value, str) or len(value) > 255 or not ENTITY.fullmatch(value):
        raise _lint(path)
    return value


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _strings(k)
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)


def _plain(value) -> bool:
    """Only strings, integers and lists or objects of them (no floats, bools or null)."""
    if isinstance(value, dict):
        return all(isinstance(k, str) and _plain(v) for k, v in value.items())
    if isinstance(value, list):
        return all(_plain(v) for v in value)
    return isinstance(value, str) or type(value) is int


@dataclass
class Plan:
    """The checked content: entities only read, those acted on, the services' tier, scenes used."""

    read: list               # (entity_id, path)
    targets: list            # (entity_id, path)
    service_tier: str
    scenes: list             # (scene entity_id, path)
    climate: list = field(default_factory=list)  # (entity_id, service, value, path)
    lights: list = field(default_factory=list)   # (entity_id, settings, path)


def check_rendered(kind: str, object_id: str, rendered: Any) -> Plan:
    """Shape of the rendered config (HomeConfigRenderer output) and what it references."""
    # The sole boolean is the explicit native automation run-state field. All other
    # rendered values retain the original closed scalar grammar.
    plain = ({k: v for k, v in rendered.items()
              if not (kind == "automation" and k == "initial_state" and type(v) is bool)}
             if isinstance(rendered, dict) else rendered)
    if (not isinstance(rendered, dict) or not _plain(plain)
            or any(TEMPLATE.search(s) for s in _strings(rendered))
            or len(json.dumps(rendered, sort_keys=True, separators=(",", ":"),
                              ensure_ascii=False).encode("utf-8")) > MAX_BYTES):
        raise _lint()
    if rendered.get("id") != object_id:
        raise _lint("id")
    return _scene(rendered) if kind == "scene" else _automation(rendered)


def _automation(a: dict) -> Plan:
    queued = a.get("mode") in ("queued", "parallel")
    _exact(a, {"id", "alias", "description", "mode", "triggers", "conditions", "actions"}
           | ({"max"} if queued else set()) | ({"initial_state"} if "initial_state" in a else set()))
    if "initial_state" in a and not isinstance(a["initial_state"], bool):
        raise _lint("initial_state")
    _text(a["alias"], 1, 100, "alias")
    _text(a["description"], 0, 500, "description")
    if a["mode"] not in MODES:
        raise _lint("mode")
    if queued:
        _int(a["max"], 1, 5, "max")
    plan = Plan([], [], "T1", [])
    if not isinstance(a["triggers"], list) or not 1 <= len(a["triggers"]) <= 10:
        raise _lint("triggers")
    for i, t in enumerate(a["triggers"]):
        _trigger(t, f"triggers[{i}]", plan)
    if not isinstance(a["conditions"], list) or len(a["conditions"]) > 10:
        raise _lint("conditions")
    leaves = groups = 0
    for i, c in enumerate(a["conditions"]):
        p = f"conditions[{i}]"
        if isinstance(c, dict) and c.get("condition") == "or":
            _exact(c, {"condition", "conditions"}, path=p)
            groups += 1
            if (groups > 1 or not isinstance(c["conditions"], list)
                    or not 2 <= len(c["conditions"]) <= 10):
                raise _lint(p)
            for j, leaf in enumerate(c["conditions"]):
                _condition(leaf, f"{p}.conditions[{j}]", plan)
                leaves += 1
        else:
            _condition(c, p, plan)
            leaves += 1
    if leaves > 10:
        raise _lint("conditions")
    if not isinstance(a["actions"], list) or not a["actions"]:
        raise _lint("actions")
    first = a["actions"][0]
    if isinstance(first, dict) and "choose" in first:
        if len(a["actions"]) != 1:
            raise _lint("actions")
        _trigger_choices(first, len(a["triggers"]), leaves, plan)
    else:
        _sequence(a["actions"], "actions", plan)
    return plan


def _trigger_choices(action: dict, trigger_count: int, leaves: int, plan: Plan) -> None:
    path = "actions[0].choose"
    choices = _exact(action, {"choose"}, path=path)["choose"]
    if not isinstance(choices, list) or len(choices) != trigger_count or trigger_count < 2:
        raise _lint(path)
    steps = 0
    for i, value in enumerate(choices):
        p = f"{path}[{i}]"
        choice = _exact(value, {"conditions", "sequence"}, path=p)
        conditions, seq = choice["conditions"], choice["sequence"]
        if not isinstance(conditions, list) or not 1 <= len(conditions) <= 11:
            raise _lint(p + ".conditions")
        if conditions[0] != {"condition": "trigger", "id": str(i)}:
            raise _lint(p + ".conditions[0]")
        leaves += len(conditions) - 1
        if leaves > 10:
            raise _lint(path)
        for j, condition in enumerate(conditions[1:], start=1):
            _condition(condition, f"{p}.conditions[{j}]", plan)
        steps += _sequence(seq, p + ".sequence", plan)
        if steps > 20 or all("delay" in step for step in seq):
            raise _lint(p + ".sequence")


def _sequence(seq, path: str, plan: Plan) -> int:
    # The server may add a fixed Celsius guard immediately before a setpoint action.
    # A signed payload still cannot make arbitrary action-time conditions.
    if not isinstance(seq, list) or not 1 <= len(seq) <= 40:
        raise _lint(path)
    guard = None
    count = 0
    for i, step in enumerate(seq):
        p = f"{path}[{i}]"
        if isinstance(step, dict) and "condition" in step:
            if guard is not None:
                raise _lint(p)
            guard = _exact(step, {"condition", "entity_id", "attribute", "state"}, path=p)
            continue
        _action(step, p, plan)
        if step.get("action") == "climate.set_temperature":
            if guard != {"condition": "state", "entity_id": step["target"]["entity_id"],
                         "attribute": "temperature_unit", "state": "°C"}:
                raise _lint(p)
        elif guard is not None:
            raise _lint(p)
        guard = None
        count += 1
    if guard is not None or not 1 <= count <= 20:
        raise _lint(path)
    return count


def _seconds(value, low: int, path: str) -> None:
    _int(_exact(value, {"seconds"}, path=path)["seconds"], low, 86400, path)


def _trigger(t, p: str, plan: Plan) -> None:
    kind = t.get("trigger") if isinstance(t, dict) else None
    if kind == "state":
        _exact(t, {"trigger", "entity_id", "to"}, {"from", "for"}, p)
        plan.read.append((_entity(t["entity_id"], p + ".entity_id"), p + ".entity_id"))
        _token(t["to"], p + ".to")
        if "from" in t:
            _token(t["from"], p + ".from")
        if "for" in t:
            _seconds(t["for"], 1, p + ".for")
    elif kind == "numeric_state":
        _exact(t, {"trigger", "entity_id", "for"}, {"above", "below"}, p)
        if "above" not in t and "below" not in t:
            raise _lint(p)
        plan.read.append((_entity(t["entity_id"], p + ".entity_id"), p + ".entity_id"))
        for k in ("above", "below"):
            if k in t:
                _int(t[k], -1_000_000, 1_000_000, f"{p}.{k}")
        _seconds(t["for"], 0, p + ".for")
    elif kind == "time":
        _exact(t, {"trigger", "at"}, path=p)
        if not isinstance(t["at"], str) or not TIME.fullmatch(t["at"]):
            raise _lint(p + ".at")
    elif kind == "sun":
        _exact(t, {"trigger", "event"}, {"offset"}, p)
        if t["event"] not in SUN_EVENTS:
            raise _lint(p + ".event")
        if "offset" in t and (not isinstance(t["offset"], str) or not OFFSET.fullmatch(t["offset"])):
            raise _lint(p + ".offset")
    elif kind == "time_pattern":
        _exact(t, {"trigger", "minutes"}, path=p)
        m = re.fullmatch(r"/([1-9][0-9]?)", t["minutes"]) if isinstance(t["minutes"], str) else None
        if m is None or int(m.group(1)) > 59:
            raise _lint(p + ".minutes")
    else:
        raise _lint(p)


def _condition(c, p: str, plan: Plan) -> None:
    kind = c.get("condition") if isinstance(c, dict) else None
    if kind == "state":
        _exact(c, {"condition", "entity_id", "state"}, path=p)
        plan.read.append((_entity(c["entity_id"], p + ".entity_id"), p + ".entity_id"))
        _token(c["state"], p + ".state")
    elif kind == "numeric_state":
        _exact(c, {"condition", "entity_id"}, {"above", "below"}, p)
        if "above" not in c and "below" not in c:
            raise _lint(p)
        plan.read.append((_entity(c["entity_id"], p + ".entity_id"), p + ".entity_id"))
        for k in ("above", "below"):
            if k in c:
                _int(c[k], -1_000_000, 1_000_000, f"{p}.{k}")
    elif kind == "time":
        _exact(c, {"condition"}, {"after", "before", "weekday"}, p)
        if len(c) == 1:
            raise _lint(p)
        for k in ("after", "before"):
            if k in c and (not isinstance(c[k], str) or not TIME.fullmatch(c[k])):
                raise _lint(f"{p}.{k}")
        days = c.get("weekday", ["mon"])
        if (not isinstance(days, list) or not 1 <= len(days) <= 7
                or any(d not in WEEKDAYS for d in days) or len(set(days)) != len(days)):
            raise _lint(p + ".weekday")
    elif kind == "sun":
        _exact(c, {"condition"}, {"after", "before"}, p)
        if len(c) == 1 or any(c[k] not in SUN_EVENTS for k in ("after", "before") if k in c):
            raise _lint(p)
    else:
        raise _lint(p)


def _action(x, p: str, plan: Plan) -> None:
    if isinstance(x, dict) and "delay" in x:
        _exact(x, {"delay"}, path=p)
        _seconds(x["delay"], 0, p + ".delay")
        return
    if isinstance(x, dict) and x.get("action") == "scene.turn_on":
        _exact(x, {"action", "target"}, path=p)
        target = _exact(x["target"], {"entity_id"}, path=p + ".target")["entity_id"]
        if not isinstance(target, str) or not target.startswith("scene."):
            raise _lint(p + ".target")
        plan.scenes.append((_entity(target, p + ".target"), p + ".target"))
        return
    _exact(x, {"action", "target"}, {"data"}, p)
    rule = CONFIG_SERVICES.get(x["action"]) if isinstance(x["action"], str) else None
    if rule is None:
        raise _lint(p + ".action")
    tier, spec, required = rule
    targets = _exact(x["target"], {"entity_id"}, path=p + ".target")["entity_id"]
    if not isinstance(targets, list) or not 1 <= len(targets) <= 20:
        raise _lint(p + ".target")
    domain = x["action"].split(".", 1)[0]
    for j, e in enumerate(targets):
        if _entity(e, f"{p}.target.entity_id[{j}]").split(".", 1)[0] != domain:
            raise _lint(f"{p}.target.entity_id[{j}]")
        plan.targets.append((e, f"{p}.target.entity_id[{j}]"))
    if len(set(targets)) != len(targets):
        raise _lint(p + ".target")
    data = x.get("data", {})
    if not isinstance(data, dict) or ("data" in x and not data):
        raise _lint(p + ".data")  # The renderer omits an empty data object.
    for key, value in data.items():
        bound = spec.get(key)
        if bound is None or not _allowed_setting(bound, value):
            raise _lint(f"{p}.data.{key}")
    if any(k not in data for k in required) or {"rgb_color", "color_temp_kelvin"} <= data.keys():
        raise _lint(p + ".data")
    if domain == "light" and data:
        plan.lights.extend((entity, data, p) for entity in targets)
    if domain == "climate":
        value = data.get("temperature") if x["action"] == "climate.set_temperature" else data.get("hvac_mode")
        for entity in targets:
            plan.climate.append((entity, x["action"], value, p))
    if TIER_ORDER[tier] > TIER_ORDER[plan.service_tier]:
        plan.service_tier = tier


def _allowed_setting(bound, value) -> bool:
    if bound == "rgb":
        return isinstance(value, list) and valid_rgb(value)
    if isinstance(bound, list):
        return value in bound
    return type(value) is int and bound[0] <= value <= bound[1]


def _scene(s: dict) -> Plan:
    _exact(s, {"id", "name", "entities"})
    _text(s["name"], 1, 100, "name")
    if not isinstance(s["entities"], dict) or not 1 <= len(s["entities"]) <= 20:
        raise _lint("entities")
    plan = Plan([], [], "T1", [])
    for entity, member in s["entities"].items():
        p = f"entities.{entity}"
        spec = SCENE_MEMBERS.get(_entity(entity, p).split(".", 1)[0])
        if spec is None:
            raise _lint(p)
        states, attributes = spec
        _exact(member, {"state"}, set(attributes), p)
        if member["state"] not in states:
            raise _lint(p + ".state")
        for key, bound in attributes.items():
            if key in member and not _allowed_setting(bound, member[key]):
                raise _lint(f"{p}.{key}")
        if "rgb_color" in member and ("color_temp_kelvin" in member or member["state"] != "on"):
            raise _lint(p + ".rgb_color")
        if entity.startswith("light.") and member["state"] == "on" and len(member) > 1:
            plan.lights.append((entity, member, p))
        plan.targets.append((entity, p))
    return plan


def core(result: str, code: str | None, executed_at: int | None = None, *,
         config: dict | None = None, validation: list | None = None) -> dict:
    """A receipt core for a config command (no entity records)."""
    return {"result": result, "code": code, "executed_at": executed_at, "state_before": [],
            "state_after": [], "config": config,
            "validation": list(validation or [])[:LIMITS["max_validation"]]}


# -- the writer --------------------------------------------------------------------------------
class ConfigWriter:
    def __init__(self, ports: ConfigPorts, *, selection: frozenset, allowed: Callable[[str], bool],
                 live_tier: Callable[[str], str], max_tier: str, objects: dict,
                 locks: dict | None = None, wall: Callable[[], float] = time.time,
                 climate_allowed: Callable[[str, str, Any], bool] | None = None,
                 light_allowed: Callable[[str, Mapping], bool] | None = None,
                 manual_binding: Callable[[], dict] | None = None,
                 manual_capable: Callable[[], bool] | None = None) -> None:
        self.ports = ports
        self.selection = selection
        self.allowed = allowed
        self.live_tier = live_tier
        self.climate_allowed = climate_allowed
        self.light_allowed = light_allowed
        self.max_tier = max_tier
        self.manual_binding = manual_binding
        self.manual_capable = manual_capable
        self.manual_changed: Callable[[], None] | None = None
        self.manual_settled: Callable[[], Awaitable] | None = None
        # Persisted: "kind:object_id" -> {present, entity_id, versions, [members, targets], [pending]}.
        self.objects = objects
        self.wall = wall
        # One writer per file: shared by every entry of this Home Assistant (hass.data).
        self.locks = {} if locks is None else locks
        # Kinds whose file could not be restored: no further writes by any entry until HA restarts.
        self.broken: set = self.locks.setdefault("_broken", set())

    async def scene(self, entity_id: str) -> dict | None:
        """A Iconic Home scene by its entity id, as Home Assistant has it now (S3.3b-3):
        {member entity_id: target}. None unless the record is settled, the registry still maps
        the object to this entity and the file entry is the version this connector wrote."""
        for key, record in list(self.objects.items()):
            if not (key.startswith("scene:") and record.get("present")
                    and record.get("entity_id") == entity_id):
                continue
            object_id = key.split(":", 1)[1]
            if ("pending" in record or not record.get("versions")
                    or self.ports.entity_for("scene", object_id) != entity_id):
                return None
            try:
                _, entries = await self._read("scene")
                index = self._find(entries, object_id)
            except Exception:  # noqa: BLE001 - unreadable: not activated
                return None
            if index is None or version_of(entries[index]) != record["versions"][-1]:
                return None  # Changed by hand since: its members are unknown.
            targets = entries[index].get("entities")
            if not isinstance(targets, dict) or not targets or sorted(targets) != record.get("members"):
                return None
            return copy.deepcopy(dict(targets))
        return None

    async def automation_review_required(self, enabled: Callable[[str], bool]) -> bool:
        """Read managed rules locally, through the same lock as a config command."""
        kind = "automation"
        async with self.locks.setdefault(kind, asyncio.Lock()):
            managed = {
                key.removeprefix("automation:"): record
                for key, record in self.objects.items()
                if key.startswith("automation:") and (record.get("present") or "pending" in record)
            }
            if not managed:
                return False

            try:
                _, entries = await self._read(kind)
                for object_id, record in managed.items():
                    versions = record.get("versions")
                    if "pending" in record or not versions:
                        return True
                    index = self._find(entries, object_id)
                    if index is None or version_of(entries[index]) != versions[-1]:
                        return True
                    entity_id = self.ports.entity_for(kind, object_id)
                    if entity_id is None or not enabled(entity_id):
                        return True
            except (OSError, Refusal, TypeError, ValueError):
                return True  # The local configuration cannot be verified.
        return False

    def capable(self) -> bool:
        """Both editor files are loaded by Home Assistant (capabilities config.*)."""
        try:
            return all(self.ports.ready(kind) for kind in KINDS)
        except Exception:  # noqa: BLE001 - unknown means not capable
            return False

    def rule_state_capable(self) -> bool:
        """Advertised only with an actual state reader, never from file-write support alone."""
        return self.capable() and callable(self.ports.automation_state)

    async def run(self, command: Mapping, started: Callable[[], Awaitable[None]]) -> dict:
        """One leased config command; returns the receipt core. ``started`` is awaited
        once, right before the first effect. Raises only for an unexpected error."""
        action, payload = command.get("action"), command.get("payload")
        kind = payload.get("kind") if isinstance(payload, Mapping) else None
        object_id = payload.get("object_id") if isinstance(payload, Mapping) else None
        named = kind in KINDS and isinstance(object_id, str) and bool(OBJECT_ID.fullmatch(object_id))
        try:
            self._payload(action, payload)
            if TIER_ORDER.get(command.get("tier"), 3) > TIER_ORDER.get(self.max_tier, 0):
                raise Refusal("refused", "local_policy")  # Above the local maximum tier.
            if not self.ports.ready(kind):
                raise Refusal("refused", "local_policy")
            if action != "config.remove":
                if (kind == "automation" and "initial_state" in payload["rendered"]
                        and not self.rule_state_capable()):
                    raise Refusal("refused", "local_policy")
                if "execution" in payload:
                    from .managed_execution import validate, InvalidExecution
                    if (kind != "automation" or self.manual_binding is None
                            or self.manual_capable is None or not self.manual_capable()):
                        raise Refusal("refused", "local_policy")
                    try:
                        plan = validate(payload["execution"], object_id, payload["rendered"],
                                        self.manual_binding())
                    except InvalidExecution as err:
                        raise Refusal("refused", "local_policy") from err
                    self._check_scope(plan, command["tier"])
                    await self._check_execution_scenes(payload["execution"], command["tier"])
                else:
                    self._check_scope(check_rendered(kind, object_id, payload["rendered"]),
                                      command["tier"])
            async with self.locks.setdefault(kind, asyncio.Lock()):
                return await self._write(action, kind, object_id, payload, started)
        except Refusal as refusal:
            config = self._config(kind, object_id, None, None) if named else None
            return core(refusal.result, refusal.code, config=config, validation=refusal.validation)
        finally:
            if self.manual_settled is not None:
                await self.manual_settled()

    @staticmethod
    def _payload(action, payload) -> None:
        if action not in CONFIG_ACTIONS or not isinstance(payload, Mapping):
            raise Refusal("refused", "local_policy")
        keys = ({"kind", "object_id", "base_version"} if action == "config.remove"
                else {"kind", "object_id", "base_version", "rendered", "version"})
        if action != "config.remove" and "execution" in payload:
            keys.add("execution")
        base = payload.get("base_version")
        if (set(payload) != keys or payload["kind"] not in KINDS
                or not isinstance(payload["object_id"], str)
                or not OBJECT_ID.fullmatch(payload["object_id"])
                or not ((base is None and action != "config.remove")
                        or (isinstance(base, str) and HEX64.fullmatch(base)))):
            raise Refusal("refused", "local_policy")
        if "execution" in payload and payload["kind"] != "automation":
            raise Refusal("refused", "local_policy")
        if action != "config.remove" and payload["version"] != version_of(payload["rendered"]):
            raise Refusal("refused", "local_policy")  # The version is not the rendered config's.

    async def _check_execution_scenes(self, execution: dict, tier: str) -> None:
        for sealed in execution["scenes"]:
            record = self.objects.get("scene:" + sealed["object_id"])
            targets = await self.scene(sealed["entity_id"])
            if (not record or targets is None or record.get("versions", [None])[-1] != sealed["version"]
                    or version_of(targets) != version_of(sealed["rendered"]["entities"])):
                raise Refusal("refused", "local_policy")
            self._check_scope(check_rendered("scene", sealed["object_id"], sealed["rendered"]), tier)

    async def verified_executions(self) -> tuple[dict, int]:
        """Current owned native plans only. No cached file, entity or scene is authority.

        A legacy or explicitly disabled plan is counted as unprotected. Any protected
        plan that cannot be proved makes the whole protected report review_required.
        This method has no write effects and is used again before every guarded step.
        """
        from .managed_execution import validate, InvalidExecution, digest
        managed = {key.split(":", 1)[1]: value for key, value in self.objects.items()
                   if key.startswith("automation:") and (value.get("present") or "pending" in value)}
        if len(managed) > 1000:
            raise Refusal("refused", "local_policy")
        if not managed:
            return {}, 0
        _, entries = await self._read("automation")
        result, unprotected = {}, 0
        for object_id, record in managed.items():
            versions = record.get("versions")
            execution = record.get("executions", {}).get(versions[-1]) if versions else None
            if execution is None:
                # An interrupted guarded write is never quietly labelled legacy.
                if record.get("pending", {}).get("execution") is not None:
                    raise Refusal("refused", "local_policy")
                unprotected += 1
                continue
            index = self._find(entries, object_id)
            entity = self.ports.entity_for("automation", object_id)
            if ("pending" in record or not record.get("present") or index is None or entity is None
                    or record.get("entity_id") != entity
                    or version_of(entries[index]) != versions[-1]
                    or self.manual_binding is None):
                raise Refusal("refused", "local_policy")
            try:
                plan = validate(execution, object_id, entries[index], self.manual_binding())
            except InvalidExecution as err:
                raise Refusal("refused", "local_policy") from err
            self._check_scope(plan, self.max_tier)
            await self._check_execution_scenes(execution, self.max_tier)
            result[object_id] = {"entity_id": entity, "version": versions[-1],
                                 "execution_sha256": digest(execution),
                                 "execution": copy.deepcopy(execution)}
            if not execution["policy"]["enabled"]:
                unprotected += 1
        return result, unprotected

    def _check_scope(self, plan: Plan, tier: str) -> None:
        for entity, path in plan.read + plan.targets:
            if entity not in self.selection or not self.allowed(entity):
                raise Refusal("refused", "unsupported_entity",
                              [{"path": _path(path), "code": "unsupported_entity",
                                "message": "Not shared with Iconic Home."}])
        if TIER_ORDER[plan.service_tier] > TIER_ORDER.get(tier, 0):
            raise Refusal("refused", "tier_mismatch")
        for entity, path in plan.targets:
            live = self.live_tier(entity)
            if TIER_ORDER.get(live, 3) >= TIER_ORDER["T3"] or TIER_ORDER[live] > TIER_ORDER.get(tier, 0):
                raise Refusal("refused", "tier_mismatch",
                              [{"path": _path(path), "code": "tier_mismatch",
                                "message": "Needs a higher approval level."}])
        for entity, service, value, path in plan.climate:
            if self.climate_allowed is None or not self.climate_allowed(entity, service, value):
                raise Refusal("refused", "unsupported_entity",
                              [{"path": _path(path), "code": "unsupported_entity",
                                "message": "Check the thermostat unit, supported settings and range."}])
        for entity, settings, path in plan.lights:
            allowed = self.light_allowed(entity, settings) if self.light_allowed else "rgb_color" not in settings
            if not allowed:
                raise Refusal("refused", "unsupported_entity",
                              [{"path": _path(path), "code": "unsupported_entity",
                                "message": "Check the light's supported settings and range."}])
        managed = {o.get("entity_id"): o for key, o in self.objects.items()
                   if key.startswith("scene:") and o.get("present")}
        for entity, path in plan.scenes:
            if entity not in managed:
                raise Refusal("refused", "unsupported_entity",
                              [{"path": _path(path), "code": "unsupported_entity",
                                "message": "Not a Iconic Home scene."}])
            # Activating a scene acts on its members: the same checks, at this command's tier.
            members = managed[entity].get("members")
            if not members:
                raise Refusal("refused", "unsupported_entity",
                              [{"path": _path(path), "code": "unsupported_entity",
                                "message": "Not a Iconic Home scene."}])  # Members unknown: not checkable.
            self._check_scope(Plan([], [(m, path) for m in members], "T1", []), tier)

    async def _read(self, kind: str) -> tuple[str | None, list]:
        text = await self.ports.read_text(kind)
        try:
            entries = self.ports.parse(text) if text else []
        except Exception as err:  # noqa: BLE001 - an unreadable file is never rewritten
            raise Refusal("failed", "ha_error") from err
        entries = [] if entries is None else entries
        if not isinstance(entries, list):
            raise Refusal("failed", "ha_error")
        return text, entries

    @staticmethod
    def _find(entries: list, object_id: str) -> int | None:
        found = [i for i, e in enumerate(entries) if isinstance(e, dict) and e.get("id") == object_id]
        if len(found) > 1:
            raise Refusal("conflict", "local_policy")  # Duplicated by hand: not ours to fix.
        return found[0] if found else None

    def _settle_pending(self, key: str, entries: list, index: int | None, kind: str,
                        object_id: str) -> None:
        """A write interrupted after its intent was saved (restart, cancel): the file decides."""
        record = self.objects.get(key)
        if not record or "pending" not in record:
            return
        pending = record.pop("pending")
        if index is None:
            record.update(present=False, entity_id=None)
            return
        version = version_of(entries[index])
        record.update(present=True, entity_id=self.ports.entity_for(kind, object_id))
        if kind == "scene" and isinstance(entries[index].get("entities"), dict):
            record["members"] = sorted(entries[index]["entities"])
            record["targets"] = copy.deepcopy(dict(entries[index]["entities"]))
        versions = [v for v in record.get("versions", []) if v != version]
        if version == pending.get("version") or len(versions) < len(record.get("versions", [])):
            record["versions"] = (versions + [version])[-HISTORY_MAX:]
            if version == pending.get("version") and pending.get("execution") is not None:
                record.setdefault("executions", {})[version] = copy.deepcopy(pending["execution"])
            if record.get("executions"):
                record["executions"] = {v: e for v, e in record["executions"].items()
                                        if v in record["versions"]}

    async def _write(self, action, kind, object_id, payload, started) -> dict:
        if kind in self.broken:
            raise Refusal("refused", "local_policy")  # A failed restore: the owner checks the file.
        key = f"{kind}:{object_id}"
        text, entries = await self._read(kind)
        index = self._find(entries, object_id)
        self._settle_pending(key, entries, index, kind, object_id)
        current = version_of(entries[index]) if index is not None else None
        record = self.objects.get(key)
        if index is not None and not (record and record.get("present")):
            raise Refusal("conflict", "local_policy")  # Not an object this connector created.
        entity_before = self.ports.entity_for(kind, object_id)
        if index is None and entity_before is not None and record is None:
            raise Refusal("conflict", "local_policy")  # A registry entity this connector never made.
        if index is None and payload["base_version"] is not None:
            raise Refusal("conflict", "not_found")
        if current != payload["base_version"]:
            raise Refusal("conflict", "version_mismatch")
        if action == "config.rollback" and (
                record is None or payload["version"] not in record.get("versions", [])
                or payload["version"] == current):
            raise Refusal("refused", "local_policy")  # Not a version this connector wrote here.
        if (kind == "automation" and action != "config.remove" and "execution" not in payload
                and record and record.get("executions")):
            raise Refusal("refused", "local_policy")  # No legacy rollback can remove the guard.
        if (kind == "automation" and action != "config.remove" and index is not None
                and "initial_state" in entries[index] and "initial_state" not in payload["rendered"]):
            raise Refusal("refused", "local_policy")  # A legacy payload cannot silently erase an explicit pause.
        if action != "config.remove":
            try:
                await self.ports.validate(kind, object_id, copy.deepcopy(payload["rendered"]))
            except Exception as err:  # noqa: BLE001 - HA raises for an invalid config
                raise Refusal("refused", "validate_config", validation_items(err)) from err
        updated = list(entries)
        if action == "config.remove":
            del updated[index]
        elif index is None:
            updated.append(copy.deepcopy(payload["rendered"]))
        else:
            updated[index] = copy.deepcopy(payload["rendered"])
        new_text = self.ports.dump(updated)
        await self.ports.backup(kind, text)
        before = dict(record or {"present": False, "entity_id": None, "versions": []})
        pending = {"action": action, "version": payload.get("version")}
        if "execution" in payload:
            pending["execution"] = copy.deepcopy(payload["execution"])
        if self.manual_changed is not None:
            self.manual_changed()  # Close old runs synchronously, before the first file effect.
        self.objects[key] = dict(before, pending=pending)
        await started()  # Durable "started" and the intent (same store) before any effect.
        # Shielded: a cancel (entry reload, shutdown) never stops a write between swap and restore,
        # and the caller keeps the file lock until the write has finished.
        effect = asyncio.ensure_future(self._effect(action, kind, object_id, payload, text, new_text,
                                                    current, before, entity_before))
        cancelled = False
        while True:
            try:
                result = await asyncio.shield(effect)
                break
            except asyncio.CancelledError:
                if effect.done():
                    raise
                cancelled = True
        if cancelled:
            raise asyncio.CancelledError
        return result

    async def _effect(self, action, kind, object_id, payload, text, new_text, current, before,
                      entity_before) -> dict:
        key = f"{kind}:{object_id}"
        executed_at = int(self.wall())
        try:
            await self.ports.write_text(kind, new_text)
        except Exception as err:  # noqa: BLE001 - atomic: the file is as it was
            self.objects[key] = before
            self._log(f"could not save {kind} {object_id} ({type(err).__name__})", entity_before)
            return core("failed", "ha_error", config=self._config(kind, object_id, current, None))
        try:
            await self.ports.reload(kind, object_id)
            _, after = await self._read(kind)
            index_after = self._find(after, object_id)
            version_after = version_of(after[index_after]) if index_after is not None else None
            if action == "config.remove":
                if index_after is not None:
                    return await self._restore(kind, object_id, text, "ha_error", None, entity_before,
                                               before)
            else:
                entity = await self._entity(kind, object_id) if version_after is not None else None
                if entity is None or version_after != payload["version"]:
                    return await self._restore(kind, object_id, text, "not_found" if entity is None else "ha_error",
                                               None, entity_before, before)
                if (kind == "automation" and "initial_state" in payload["rendered"]
                        and not await self._rule_state(entity, payload["rendered"]["initial_state"])):
                    return await self._restore(kind, object_id, text, "ha_error", None, entity_before, before)
        except Exception as err:  # noqa: BLE001 - reload, read-back or registry failed
            return await self._restore(kind, object_id, text, "ha_error", err, entity_before, before)
        if action == "config.remove":
            if entity_before:
                try:
                    self.ports.remove_entity(entity_before)  # No orphan in the registry.
                except Exception:  # noqa: BLE001 - the file no longer has it; say so
                    self._log(f"removed {kind} {object_id} but not its registry entry", entity_before)
            self.objects[key] = dict(before, present=False, entity_id=None)
            self._log(f"removed {kind} {object_id}", None)
            return core("executed", None, executed_at,
                        config=self._config(kind, object_id, None, None))
        try:
            self.ports.label(entity)
        except Exception:  # noqa: BLE001 - the label is a marker for people; the store decides
            pass
        versions = [v for v in before.get("versions", []) if v != version_after]
        record = {"present": True, "entity_id": entity,
                  "versions": (versions + [version_after])[-HISTORY_MAX:]}
        if kind == "automation":
            executions = dict(before.get("executions", {}))
            if "execution" in payload:
                executions[version_after] = copy.deepcopy(payload["execution"])
            if executions:
                record["executions"] = {v: e for v, e in executions.items() if v in record["versions"]}
        if kind == "scene":
            record["members"] = sorted(payload["rendered"]["entities"])
            record["targets"] = copy.deepcopy(payload["rendered"]["entities"])  # For scene.turn_on (S3.3b-3).
        self.objects[key] = record
        verb = ("restored an earlier version of" if action == "config.rollback"
                else "created" if current is None else "updated")
        self._log(f"{verb} {kind} {object_id}", entity)
        return core("executed", None, executed_at,
                    config=self._config(kind, object_id, version_after, entity))

    async def _entity(self, kind: str, object_id: str) -> str | None:
        for attempt in range(ENTITY_WAIT):
            entity = self.ports.entity_for(kind, object_id)
            if entity:
                return entity
            if attempt + 1 < ENTITY_WAIT:
                await (self.ports.sleep or asyncio.sleep)(ENTITY_EVERY)
        return None

    async def _rule_state(self, entity: str, enabled: bool) -> bool:
        expected = "on" if enabled else "off"
        if not callable(self.ports.automation_state):
            return False
        for attempt in range(ENTITY_WAIT):
            if self.ports.automation_state(entity) == expected:
                return True
            if attempt + 1 < ENTITY_WAIT:
                await (self.ports.sleep or asyncio.sleep)(ENTITY_EVERY)
        return False

    async def _restore(self, kind, object_id, text, code, err, entity, before) -> dict:
        """Put the previous file back and reload; report what Home Assistant shows then."""
        version = None
        reason = f" ({type(err).__name__})" if err is not None else ""
        try:
            await self.ports.write_text(kind, text if text is not None else self.ports.dump([]))
            await self.ports.reload(kind, object_id)
            _, entries = await self._read(kind)
            index = self._find(entries, object_id)
            version = version_of(entries[index]) if index is not None else None
            if kind == "automation" and index is not None and "initial_state" in entries[index]:
                restored_entity = await self._entity(kind, object_id)
                if restored_entity is None or not await self._rule_state(restored_entity, entries[index]["initial_state"]):
                    raise RuntimeError("restored rule state not verified")
        except Exception:  # noqa: BLE001 - the backup store still holds the previous content
            self.broken.add(kind)  # The intent stays pending; the next start reads the file.
            self._log(f"could not apply {kind} {object_id}{reason} nor restore its file; "
                      "the previous content is in the Iconic Home backup. Iconic Home makes no further "
                      f"{kind} changes until Home Assistant restarts after the file is fixed", entity)
        else:
            self.objects[f"{kind}:{object_id}"] = before
            self._log(f"could not apply {kind} {object_id}{reason}; the previous version is back",
                      entity)
            try:
                orphan = self.ports.entity_for(kind, object_id)
                if version is None and entity is None and orphan:
                    self.ports.remove_entity(orphan)  # Registered by the failed create's reload.
            except Exception:  # noqa: BLE001 - the file is right; only the registry keeps an entry
                self._log(f"could not remove the registry entry of {kind} {object_id}", None)
        return core("failed", code, config=self._config(kind, object_id, version, None))

    @staticmethod
    def _config(kind, object_id, version, entity) -> dict:
        return {"object_id": object_id, "kind": kind, "version_after": version, "entity_id": entity}

    def _log(self, text: str, entity: str | None) -> None:
        try:
            self.ports.logbook(f"Iconic Home {text}.", entity)
        except Exception:  # noqa: BLE001 - the logbook never decides an outcome
            pass

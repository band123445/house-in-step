"""Closed, sealed execution description for an approved native automation.

A managed_step call carries references only. Its action and target set are resolved
from this locally verified document, never from the caller's service data.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re

CAPABILITY = "config.manual_priority"
SCHEMA = "iconic-home-managed-execution/1"
STATUS_SCHEMA = "iconic-home-manual-priority/1"
SERVICE = "managed_step"
MIN_HOLD = 60
MAX_HOLD = 7200
MAX_STATUS_BYTES = 11200  # Leaves room in the existing 12288-byte Hub receipt projection.
BINDING_FIELDS = ("installation_id", "generation", "selection_revision", "selection_hash")
HEX64 = re.compile(r"[a-f0-9]{64}")
OBJECT_ID = re.compile(r"helpdraft_[a-f0-9]{32}")
UUID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")


class InvalidExecution(ValueError):
    def __init__(self) -> None:
        super().__init__("managed_execution_invalid")


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest(value) -> str:
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def binding_of(state: dict) -> dict:
    return {key: state.get(key) for key in BINDING_FIELDS}


def _exact(value, keys: set) -> dict:
    if not isinstance(value, dict) or set(value) != keys:
        raise InvalidExecution()
    return value


def _full(pattern, value) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def sequences(source: dict):
    actions = source["actions"]
    if isinstance(actions[0], dict) and "choose" in actions[0]:
        for index, branch in enumerate(actions[0]["choose"]):
            yield f"b{index}.", branch["sequence"]
    else:
        yield "", actions


def steps(execution: dict) -> dict:
    return {
        f"{prefix}a{index}": copy.deepcopy(step)
        for prefix, sequence in sequences(execution["source"])
        for index, step in enumerate(sequence)
        if "action" in step
    }


def guarded(execution: dict) -> dict:
    result = copy.deepcopy(execution["source"])
    plan_hash = digest(execution)
    for prefix, sequence in sequences(result):
        for index, step in enumerate(sequence):
            if "action" in step:
                sequence[index] = {
                    "action": "helpdraft_home." + SERVICE,
                    "data": {"object_id": result["id"], "execution_plan_sha256": plan_hash,
                             "step_id": f"{prefix}a{index}"},
                }
    return result


def validate(execution, object_id: str, rendered=None, binding=None):
    """Validate with the existing closed config grammar; return its logical Plan."""
    from .config_writer import check_rendered, Refusal  # Avoid a module-import cycle.

    try:
        _exact(execution, {"schema", "binding", "policy", "source", "scenes"})
        if execution["schema"] != SCHEMA or not _full(OBJECT_ID, object_id):
            raise InvalidExecution()
        bound = _exact(execution["binding"], set(BINDING_FIELDS))
        if (not _full(UUID, bound["installation_id"])
                or any(type(bound[key]) is not int or not 1 <= bound[key] <= 2147483647
                       for key in ("generation", "selection_revision"))
                or not _full(HEX64, bound["selection_hash"])
                or binding is not None and bound != binding):
            raise InvalidExecution()
        policy = _exact(execution["policy"], {"enabled", "hold_seconds"})
        if (type(policy["enabled"]) is not bool or type(policy["hold_seconds"]) is not int
                or not MIN_HOLD <= policy["hold_seconds"] <= MAX_HOLD):
            raise InvalidExecution()
        source = execution["source"]
        plan = check_rendered("automation", object_id, source)
        scenes = execution["scenes"]
        if not isinstance(scenes, list) or len(scenes) > 20:
            raise InvalidExecution()
        previous = ""
        by_entity = {}
        for scene in scenes:
            _exact(scene, {"object_id", "entity_id", "version", "rendered"})
            sid, entity = scene["object_id"], scene["entity_id"]
            if (not _full(OBJECT_ID, sid) or sid <= previous
                    or not isinstance(entity, str)
                    or re.fullmatch(r"scene\.[a-z0-9_]{1,200}", entity) is None
                    or entity in by_entity or not _full(HEX64, scene["version"])
                    or scene["version"] != digest(scene["rendered"])):
                raise InvalidExecution()
            check_rendered("scene", sid, scene["rendered"])
            previous = sid
            by_entity[entity] = scene
        if set(by_entity) != {entity for entity, _ in plan.scenes}:
            raise InvalidExecution()
        if rendered is not None and canonical(guarded(execution)) != canonical(rendered):
            raise InvalidExecution()
        if len(canonical(execution).encode("utf-8")) > 49152:
            raise InvalidExecution()
        return plan
    except (KeyError, TypeError, Refusal, RecursionError) as err:
        raise InvalidExecution() from err


def write_closure(execution: dict) -> frozenset[str]:
    result = set()
    for step in steps(execution).values():
        if step["action"] != "scene.turn_on":
            result.update(step["target"]["entity_id"])
    for scene in execution["scenes"]:
        result.update(scene["rendered"]["entities"])
    return frozenset(result)


def status_valid(value, selection_size: int) -> dict:
    _exact(value, {"schema", "state", "coverage_sha256", "protected_count",
                   "unprotected_count", "holds"})
    if (value["schema"] != STATUS_SCHEMA
            or value["state"] not in ("disabled", "ready", "holding", "review_required")
            or not _full(HEX64, value["coverage_sha256"])
            or any(type(value[key]) is not int or not 0 <= value[key] <= 1000
                   for key in ("protected_count", "unprotected_count"))
            or not isinstance(value["holds"], list) or len(value["holds"]) > selection_size):
        raise InvalidExecution()
    if (value["state"] == "disabled" and (value["protected_count"] != 0 or value["holds"])
            or value["state"] == "ready" and value["holds"]
            or value["state"] == "holding" and not value["holds"]
            or value["state"] in ("ready", "holding") and value["protected_count"] == 0
            or len(value["holds"]) > 500):
        raise InvalidExecution()
    previous = -1
    for row in value["holds"]:
        if (not isinstance(row, list) or len(row) != 3
                or any(type(item) is not int for item in row)
                or not previous < row[0] < selection_size or not 1 <= row[1] <= 4102444800 or row[2] not in (1, 2)):
            raise InvalidExecution()
        previous = row[0]
    if len(canonical(value).encode("utf-8")) > MAX_STATUS_BYTES:
        raise InvalidExecution()
    return value

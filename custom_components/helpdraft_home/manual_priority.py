"""Local, durable manual priority for sealed Iconic Home automation effects.

The coordinator never calls a device. Native provenance and dispatch are supplied
by services.py. A manual event closes intersecting runs synchronously, before any
storage await. Persisted holds are per entity; no presence/history is collected.
"""
from __future__ import annotations

import asyncio
import copy
import math
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .managed_execution import (MAX_HOLD, STATUS_SCHEMA, digest, status_valid,
                                steps, write_closure)

STORE_KEY = "manual_priority_v1"
STORE_SCHEMA = "iconic-home-manual-priority-local/1"
MAX_HOLDS = 2000  # Includes still-live holds for a recently narrowed selection.
MAX_RUNS = 1000
CLOCK_SLACK = 5.0


class GuardRefusal(Exception):
    """A fixed diagnostic; never include states, names or caller payloads."""

    def __init__(self) -> None:
        super().__init__("iconic_home_managed_step_refused")


@dataclass
class Run:
    object_id: str
    context: Any
    proof: Any
    version: str
    execution_sha256: str
    binding: dict
    epoch: int
    closure: frozenset[str]
    protected: bool
    blocked: bool = False
    used: set[str] = field(default_factory=set)


class ManualPriority:
    def __init__(self, *, state: dict, writer, binding: Callable[[], dict],
                 selected: Callable[[], list[str]], local_ready: Callable[[], bool],
                 prove_rule: Callable[[dict], bool], prove_run: Callable[[Run], bool],
                 persist, changed: Callable[[], None] = lambda: None,
                 wall=time.time, monotonic=time.monotonic) -> None:
        self.state, self.writer = state, writer
        self.binding, self.selected, self.local_ready = binding, selected, local_ready
        self.prove_rule, self.prove_run, self.persist = prove_rule, prove_run, persist
        self.changed, self.wall, self.monotonic = changed, wall, monotonic
        self.running = True
        self.rules: dict[str, dict] = {}
        self.runs: dict[int, Run] = {}
        self.unprotected = 0
        self.epoch = 0
        self.holds: dict[str, dict] = {}
        self.deadlines: dict[str, float] = {}
        self.fault = False
        self.verified = False
        self.dirty = False
        self._refresh_lock = asyncio.Lock()
        self._flush_lock = asyncio.Lock()
        self.effect_lock = asyncio.Lock()
        self._wall_origin, self._mono_origin = wall(), monotonic()
        # An external event can occur just before its asynchronous Store flush or
        # while the integration is unloaded. A previous valid snapshot cannot prove
        # that nothing happened. Existing protected installations therefore receive
        # a conservative recovery interval; it is not reported as a manual event.
        self._recovery_required = any(
            isinstance(record, dict) and bool(record.get("executions"))
            for record in state.get("config_objects", {}).values()
        ) if isinstance(state.get("config_objects", {}), dict) else True
        self._recovery_deadline = 0.0
        self._load()

    def _load(self) -> None:
        raw = self.state.get(STORE_KEY)
        if raw is None:
            self._store()
            return
        try:
            if (not isinstance(raw, dict)
                    or set(raw) != {"schema", "installation_id", "epoch", "saved_at", "holds"}
                    or raw["schema"] != STORE_SCHEMA
                    or raw["installation_id"] != self.binding()["installation_id"]
                    or type(raw["epoch"]) is not int or raw["epoch"] < 0
                    or type(raw["saved_at"]) is not int or raw["saved_at"] < 1
                    or self.wall() + CLOCK_SLACK < raw["saved_at"]
                    or not isinstance(raw["holds"], dict) or len(raw["holds"]) > MAX_HOLDS):
                raise ValueError
            self.epoch = raw["epoch"]
            for entity, hold in raw["holds"].items():
                if (not isinstance(entity, str) or len(entity) > 255 or "." not in entity
                        or not isinstance(hold, dict) or set(hold) != {"until", "cause", "epoch"}
                        or any(type(hold[key]) is not int for key in hold)
                        or hold["cause"] not in (1, 2) or not 0 < hold["epoch"] <= self.epoch
                        or not 0 < hold["until"] <= raw["saved_at"] + MAX_HOLD + 1):
                    raise ValueError
                if hold["until"] > self.wall():
                    self.holds[entity] = copy.deepcopy(hold)
                    self.deadlines[entity] = self.monotonic() + hold["until"] - self.wall()
        except (KeyError, TypeError, ValueError, OverflowError):
            self.fault = True  # Corruption is never interpreted as no active hold.

    def _clock_ok(self) -> bool:
        drift = (self.wall() - self._wall_origin) - (self.monotonic() - self._mono_origin)
        if not math.isfinite(drift) or abs(drift) > CLOCK_SLACK:
            self.fail()
        return not self.fault

    def _store(self) -> None:
        # Expiry is an observation, not authority to resurrect an invalidated run.
        for entity in list(self.holds):
            if self.deadlines.get(entity, 0) <= self.monotonic():
                self.holds.pop(entity)
                self.deadlines.pop(entity, None)
        self.state[STORE_KEY] = {
            "schema": STORE_SCHEMA, "installation_id": self.binding().get("installation_id"),
            "epoch": self.epoch, "saved_at": int(self.wall()), "holds": copy.deepcopy(self.holds),
        }

    def fail(self) -> None:
        self.fault = True
        self.verified = False
        for run in self.runs.values():
            run.blocked = True
        self.changed()

    def stop(self) -> None:
        self.running = False
        self.invalidate()

    def invalidate(self) -> None:
        """A config/scope transition closes all old runs, even after later expiry."""
        self.verified = False
        for run in self.runs.values():
            run.blocked = True
        self.changed()

    async def refresh(self) -> bool:
        async with self._refresh_lock:
            if not self.running or not self._clock_ok() or not self.local_ready():
                self.verified = False
                return False
            bound = self.binding()
            try:
                rules, unprotected = await self.writer.verified_executions()
                if (bound != self.binding() or not self.local_ready()
                        or any(not self.prove_rule(rule) for rule in rules.values())):
                    raise GuardRefusal()
                for object_id, rule in rules.items():
                    rule["closure"] = write_closure(rule["execution"])
                for run in self.runs.values():
                    rule = rules.get(run.object_id)
                    if (rule is None or rule["version"] != run.version
                            or rule["execution_sha256"] != run.execution_sha256
                            or run.binding != bound):
                        run.blocked = True
                self.rules, self.unprotected, self.verified = rules, unprotected, True
                if self._recovery_required:
                    duration = max((rule["execution"]["policy"]["hold_seconds"]
                                    for rule in rules.values()
                                    if rule["execution"]["policy"]["enabled"]), default=0)
                    self._recovery_deadline = max(self._recovery_deadline, self.monotonic() + duration)
                    self._recovery_required = False
                self.prune_runs()
                return True
            except Exception:  # Configuration/provenance unavailable: effects stay closed.
                self.verified = False
                for run in self.runs.values():
                    run.blocked = True
                return False

    def prune_runs(self) -> None:
        for key, run in list(self.runs.items()):
            if not self.prove_run(run):
                self.runs.pop(key, None)

    def capture(self, object_id: str, context, proof) -> None:
        """Called by the genuine automation started_action event, before its queue wait."""
        self.prune_runs()
        rule = self.rules.get(object_id)
        if rule is None:
            return
        if len(self.runs) >= MAX_RUNS:
            self.fail()
            return
        protected = rule["execution"]["policy"]["enabled"]
        closure = rule["closure"]
        run = Run(object_id, context, proof, rule["version"], rule["execution_sha256"],
                  copy.deepcopy(self.binding()), self.epoch, closure, protected)
        run.blocked = (not self.verified or not self.local_ready() or not self._clock_ok()
                       or protected and (self.recovering() or any(self.held(entity) for entity in closure)))
        self.runs[id(context)] = run

    def recovering(self) -> bool:
        return self._recovery_required or self._recovery_deadline > self.monotonic()

    def held(self, entity: str) -> bool:
        return self.deadlines.get(entity, 0) > self.monotonic()

    def mark(self, entities, cause: int) -> bool:
        """Synchronous barrier. MAX duration across approved, enabled overlapping rules."""
        if not self.running or not self._clock_ok():
            return False
        durations: dict[str, int] = {}
        affected = frozenset(entities)
        for rule in self.rules.values():
            policy = rule["execution"]["policy"]
            if not policy["enabled"]:
                continue
            for entity in affected & rule["closure"]:
                durations[entity] = max(durations.get(entity, 0), policy["hold_seconds"])
        if not durations:
            return False
        self.epoch += 1
        for entity, seconds in durations.items():
            until = max(self.holds.get(entity, {}).get("until", 0), math.ceil(self.wall() + seconds))
            self.deadlines[entity] = max(self.deadlines.get(entity, 0), self.monotonic() + seconds)
            self.holds[entity] = {"until": until, "cause": cause, "epoch": self.epoch}
        for run in self.runs.values():
            if run.protected and run.closure & affected:
                run.blocked = True
        self._store()
        if len(self.holds) > MAX_HOLDS:
            self.fail()
            return False
        self.dirty = True
        self.changed()
        return True

    async def flush(self) -> None:
        async with self._flush_lock:
            if not self.dirty:
                return
            epoch = self.epoch
            try:
                await self.persist()
            except Exception:
                self.fail()
                raise GuardRefusal() from None
            if self.epoch == epoch:
                self.dirty = False

    async def manual_intent(self, entities: list[str]) -> None:
        # The barrier is synchronous before the first await. Refresh may only strengthen it.
        self.mark(entities, 1)
        await self.flush()

    def assert_run(self, object_id: str, plan_hash: str, step_id: str, context) -> tuple[Run, dict]:
        run = self.runs.get(id(context))
        rule = self.rules.get(object_id)
        if (not self.running or not self.verified or not self._clock_ok() or self.dirty
                or not self.local_ready() or run is None or rule is None or run.context is not context
                or run.object_id != object_id or run.blocked or not self.prove_run(run)
                or run.binding != self.binding() or run.execution_sha256 != plan_hash
                or rule["execution_sha256"] != plan_hash or rule["version"] != run.version
                or run.protected and (self.recovering()
                                      or any(self.held(entity) for entity in run.closure))):
            raise GuardRefusal()
        step = steps(rule["execution"]).get(step_id)
        if step is None or step_id in run.used:
            raise GuardRefusal()
        return run, step

    async def report(self) -> dict:
        verified = await self.refresh()
        protected = {key: rule for key, rule in self.rules.items()
                     if rule["execution"]["policy"]["enabled"]}
        try:
            if not verified or self.dirty or protected and self.recovering():
                raise GuardRefusal()
            coverage = [[key, rule["version"], rule["execution_sha256"]]
                        for key, rule in sorted(protected.items())]
            relevant = frozenset().union(*(rule["closure"] for rule in protected.values()))
            holds = [[index, self.holds[entity]["until"], self.holds[entity]["cause"]]
                     for index, entity in enumerate(self.selected())
                     if entity in relevant and self.held(entity)]
            state = "holding" if holds else "ready" if protected else "disabled"
            return status_valid({"schema": STATUS_SCHEMA, "state": state,
                                 "coverage_sha256": digest(coverage), "protected_count": len(protected),
                                 "unprotected_count": self.unprotected, "holds": holds},
                                len(self.selected()))
        except Exception:
            # A bounded failure report never truncates data and claims complete coverage.
            self.verified = False
            return {"schema": STATUS_SCHEMA, "state": "review_required",
                    "coverage_sha256": digest([]), "protected_count": 0,
                    "unprotected_count": 0, "holds": []}

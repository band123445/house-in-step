"""Outbound polling loop for one paired installation.

The loop reads Home Assistant (states, registries, config) and never opens an
inbound port. The only changes it can make are leased ha-home-model/2.1
``control.t1`` and ``config.*`` commands, and only through the local executor,
which applies the local write policy, the live tier check and its durable
journal (config commands through the config writer); the outcome
goes back as a signed ``command.receipt``. Servers that send no commands see
exactly the 0.3 behaviour.

The local kill switch is ``stop()``: Home Assistant calls it when the entry is
disabled, reloaded or removed; the executor stops with it and no request
starts afterwards.
"""
from __future__ import annotations

import asyncio
import logging
import random
import time
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from . import protocol_v2 as v2
from .client import ConnectorClient, TransportError
from .const import (
    ALLOWED_REMOTE_ACTIONS,
    AWAITING_CONFIRMATION_WINDOW,
    BACKOFF_BASE,
    BACKOFF_MAX,
    BACKOFF_RATE_LIMITED,
    BACKOFF_TRANSIENT_FOR,
    BACKOFF_TRANSIENT_MAX,
    BACKOFF_TRANSIENT_MIN,
    ISSUE_CONNECTION_CONFLICT,
    ISSUE_CONSENT_RENEWAL,
    ISSUE_CONNECTION_REVOKED,
    ISSUE_HA_VERSION_UNSUPPORTED,
    ISSUE_PAIRING_NOT_CONFIRMED,
    ISSUE_SCOPE_REQUIRES_REPAIR,
    ISSUE_SCOPE_WIDENED,
    POLL_ACTIVE_INTERVAL,
    POLL_AWAITING_CONFIRMATION_INTERVAL,
    POLL_IDLE_INTERVAL,
    REQUEST_TIMEOUT,
    SEQUENCE_RESYNC_MAX_PROBES,
)
from .executor import Executor
from .home_model import HomeView, build_home_model
from .protocol import Fault, validate_command, validate_snapshot
from .snapshot import build_snapshot

_LOGGER = logging.getLogger(__name__)

SCOPE_PAUSE_INTERVAL = 60.0
CONSENT_RENEWAL_FAST = 30.0      # The customer is likely renewing in My Home right now...
CONSENT_RENEWAL_FAST_FOR = 900.0  # ...for the first 15 minutes after the first refusal,
CONSENT_RENEWAL_INTERVAL = 300.0  # then slowly until they do.
CONFLICT_MIN_BACKOFF = 10.0       # A conflict never stops a working installation.
MIN_POLL_DELAY = 1
MAX_POLL_DELAY = 300
# Flood guard for a server that keeps suggesting sub-idle polls without work. An open
# My Home with control asks for 1 s polls (attention) and must keep them for at
# least 15 minutes; any command or read resets the budget.
FAST_POLL_BUDGET = 900.0   # s of continuous sub-idle polling without work
FAST_POLL_COOLDOWN = 60.0  # s at the idle interval after the budget is spent
MASK_CHECK_INTERVAL = 30.0  # wire 2.1.1: how often the live T1 mask is compared (§10b)
CONFIRMATION_GRACE = 60
REVOCATION_TEXT = {
    "customer_withdrawal": "sharing was ended in My Home",
    "local_owner_withdrawal": "this integration withdrew the connection",
    "re_paired": "a newer pairing replaced this one",
    "operator_action": "House in Step support ended it",
}
REVOCATION_VARIANTS = {"customer_withdrawal", "re_paired"}


@dataclass
class Hooks:
    """Home Assistant side effects, injected so the loop stays testable."""

    read_states: Callable[[list[str]], Mapping[str, Any]]
    read_config: Callable[[], dict]
    scope_relation: Callable[[], str]
    set_issue: Callable[..., None]  # (issue, active, variant=None)
    logbook: Callable[[str], None]
    persist: Callable[[bool], None]
    read_home_view: Callable[[list[str]], HomeView] | None = None


class Terminal(Exception):
    """The loop stops for good; only a new pairing or user action resumes it."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


class Runtime:
    def __init__(self, client: ConnectorClient, hooks: Hooks, *,
                 wall: Callable[[], float] = time.time,
                 monotonic: Callable[[], float] = time.monotonic,
                 jitter: Callable[[], float] = lambda: random.uniform(0.5, 1.0),
                 cadence_jitter: Callable[[], float] = lambda: random.uniform(0.9, 1.1),
                 full_jitter: Callable[[float], float] = lambda top: random.uniform(0.0, top),
                 executor: Executor | None = None) -> None:
        if client.v2 and hooks.read_home_view is None:
            raise RuntimeError("ha-home-model/2 needs the registry view")
        self.client = client
        self.hooks = hooks
        self.wall = wall
        self.monotonic = monotonic
        self.jitter = jitter
        self.failures = 0  # Long backoff (refusals, rate limits, setup).
        self.transient_failures = 0  # Short backoff; its own counter (0.5.3).
        self._transient_since: float | None = None
        self._transient_hit = False
        self._floor = 0.0  # Minimum of the last backoff (Retry-After, rate limit, refusal).
        self.needs_resync = False
        self.local_conflicts = 0
        self.last_result: str | None = None
        self.reported: str | None = None  # Last connector_state sent (v2 status).
        self.cadence_jitter = cadence_jitter
        self.full_jitter = full_jitter
        self._fast_since: float | None = None
        self._fast_blocked_until = 0.0
        self._renewal_since: float | None = None
        self._resynced = False
        self._mask_checked: float | None = None
        self.executor = executor  # None: every control command is refused (local_policy).
        self._stop = asyncio.Event()

    # -- kill switch -------------------------------------------------------
    def stop(self) -> None:
        if self.executor is not None:
            self.executor.stop()
        self.client.stop()
        self._stop.set()

    @property
    def stopped(self) -> bool:
        return self._stop.is_set()

    async def run(self) -> str:
        """Loop until stopped or a terminal condition; returns the reason."""
        try:
            while not self.stopped:
                try:
                    delay = await self.run_once()
                except Terminal as terminal:
                    self.last_result = terminal.reason
                    _LOGGER.warning("House in Step connection stopped: %s", terminal.reason)
                    return terminal.reason
                # Cadence jitter ±10% (never below 1 s for a poll-derived delay, nor
                # below the backoff's minimum, e.g. Retry-After).
                await self._wait(delay if delay <= 0 else
                                 max(MIN_POLL_DELAY, self._floor, delay * self.cadence_jitter()))
        finally:
            self.hooks.persist(True)
        return "stopped"

    async def _wait(self, delay: float) -> None:
        try:
            await asyncio.wait_for(self._stop.wait(), timeout=max(0.0, delay))
        except asyncio.TimeoutError:
            pass

    def _backoff(self, minimum: float = 0.0) -> float:
        self.failures = min(self.failures + 1, 10)
        delay = min(BACKOFF_MAX, BACKOFF_BASE * (2 ** self.failures)) * self.jitter()
        self._floor = minimum
        return max(minimum, delay)

    def _transient(self, minimum: float = 0.0) -> float:
        """A short outage (Hub restart, 5xx page, dependency_unavailable): full jitter
        within BACKOFF_TRANSIENT_MAX, so a command issued meanwhile is picked up soon
        after the Hub is back; Retry-After, when given, is the floor. The streak has
        its own counter, so a long refusal right after it starts from the beginning;
        after BACKOFF_TRANSIENT_FOR of only transient failures the long backoff applies."""
        self._transient_hit = True
        now = self.monotonic()
        if self._transient_since is None:
            self._transient_since = now
        if now - self._transient_since >= BACKOFF_TRANSIENT_FOR:
            return self._backoff(minimum)
        self.transient_failures = min(self.transient_failures + 1, 10)
        top = min(BACKOFF_TRANSIENT_MAX, BACKOFF_BASE * (2 ** self.transient_failures))
        self._floor = minimum
        return max(BACKOFF_TRANSIENT_MIN, minimum, self.full_jitter(top))

    def _customer_deadline(self) -> float:
        state = self.client.state
        deadline = state.get("customer_deadline")
        if type(deadline) is int:
            return deadline + CONFIRMATION_GRACE  # Server clock (B5: max(code, now + 900)).
        return (state.get("paired_at") or 0) + AWAITING_CONFIRMATION_WINDOW

    # -- one iteration -----------------------------------------------------
    async def run_once(self) -> float:
        self._transient_hit = False
        self._floor = 0.0
        try:
            return await self._run_once()
        finally:
            if not self._transient_hit:
                # Any answer from the server (or no request at all) ends the streak.
                self.transient_failures = 0
                self._transient_since = None

    async def _run_once(self) -> float:
        if self.stopped:
            return 0.0
        state = self.client.state
        if state["pairing_state"] == "revoked":
            self._raise_revoked_issue()
            raise Terminal("revoked")
        relation = self.hooks.scope_relation()
        self.hooks.set_issue(ISSUE_SCOPE_WIDENED, relation == "widened")
        if relation == "narrowed":
            # Local policy is stricter than the paired selection: no entity data
            # leaves; v2 tells My Home once why nothing arrives.
            self.hooks.set_issue(ISSUE_SCOPE_REQUIRES_REPAIR, True)
            self.last_result = "scope_requires_repair"
            if self.client.v2 and state["pending"] is None:
                await self._report(None, "paused_scope", once=True)
            return SCOPE_PAUSE_INTERVAL
        self.hooks.set_issue(ISSUE_SCOPE_REQUIRES_REPAIR, False)
        awaiting = state["pairing_state"] == "locally_confirmed"
        if awaiting and self.client.now() > self._customer_deadline():
            self.hooks.set_issue(ISSUE_PAIRING_NOT_CONFIRMED, True)
            raise Terminal("pairing_not_confirmed")
        try:
            if state["pending"] is not None:
                await self.client.reconcile(timeout=REQUEST_TIMEOUT)
                self.failures = 0
                return POLL_ACTIVE_INTERVAL
            if self.needs_resync:
                await self.client.resync(timeout=REQUEST_TIMEOUT,
                                         max_probes=SEQUENCE_RESYNC_MAX_PROBES,
                                         pause=lambda: self._wait(0.5))
                self.needs_resync = False
                self._resynced = True  # A conflict right after a resync is not a sequence issue.
                self.hooks.persist(True)
                return POLL_ACTIVE_INTERVAL
            if self.client.v2 and self.reported is None:
                # C2: report the connector once per start (version, install type).
                await self._report(None, "awaiting_confirmation" if awaiting else "idle", once=True)
            if self.client.v2 and state["pairing_state"] == "active":
                await self._report_mask()
                if state["pending"] is not None:
                    return POLL_ACTIVE_INTERVAL  # Status outcome unknown: reconcile it first.
            return await self._poll()
        except TransportError:
            self.last_result = "offline"
            return self._transient()
        except Fault as fault:
            return self._fault(fault)

    async def _poll(self) -> float:
        sent = self.monotonic()
        result = await self.client.poll(timeout=REQUEST_TIMEOUT)
        self.failures = 0
        self.local_conflicts = 0
        self.hooks.set_issue(ISSUE_CONSENT_RENEWAL, False)  # Any accepted poll: consent is current.
        self._renewal_since = None
        self._resynced = False
        if result.get("receipt"):
            return POLL_ACTIVE_INTERVAL
        data = result["data"]
        hint = data.get("next_poll_after")  # C2 server cadence in s (v2 only).
        if type(hint) is not int or not MIN_POLL_DELAY <= hint <= MAX_POLL_DELAY:
            hint = None  # Absent or out of bounds: today's local cadence.
        if data["connection_state"] == "revoked":
            self._revoked()
        if data["connection_state"] != "active":
            self.last_result = data["connection_state"]
            return max(POLL_AWAITING_CONFIRMATION_INTERVAL, hint or 0)
        self._mark_active()
        if data["command"] is None:
            self.last_result = "idle"
            return self._idle_delay(hint)
        self._fast_since = None  # Work arrived: the fast-poll budget starts over.
        self._fast_blocked_until = 0.0
        delay = await self._command(result, sent)
        return delay if hint is None else max(MIN_POLL_DELAY, min(hint, delay))

    def _idle_delay(self, hint: int | None) -> float:
        """Server-driven idle cadence with a local budget against floods.

        At most FAST_POLL_BUDGET seconds of continuous polling faster than the
        idle interval without receiving work; then the idle interval for
        FAST_POLL_COOLDOWN seconds, whatever the server suggests.
        """
        now = self.monotonic()
        if hint is None or hint >= POLL_IDLE_INTERVAL:
            self._fast_since = None
            return float(hint or POLL_IDLE_INTERVAL)
        if now < self._fast_blocked_until:
            return POLL_IDLE_INTERVAL
        if self._fast_since is None:
            self._fast_since = now
        if now - self._fast_since >= FAST_POLL_BUDGET:
            self._fast_since = None
            self._fast_blocked_until = now + FAST_POLL_COOLDOWN
            return POLL_IDLE_INTERVAL
        return float(max(MIN_POLL_DELAY, hint))

    async def _report_mask(self) -> None:
        """wire 2.1.1: a status when the live T1 mask differs from the one the server
        has (a tier or scope change, or none accepted yet), checked every 30 s."""
        now = self.monotonic()
        if self._mask_checked is not None and now - self._mask_checked < MASK_CHECK_INTERVAL:
            return
        self._mask_checked = now
        current = self.client.current_control()
        if current is not None and current["t1"] != self.client.control_sent:
            await self._report(None, "idle")  # Failure: compared again at the next check.

    def _mark_active(self) -> None:
        state = self.client.state
        self.hooks.set_issue(ISSUE_CONNECTION_CONFLICT, False)
        if state["pairing_state"] != "active":
            state["pairing_state"] = "active"
            # A mask sent while awaiting the customer is not kept by the server: resend.
            self.client.control_sent = None
            self._mask_checked = None
            self.hooks.set_issue(ISSUE_PAIRING_NOT_CONFIRMED, False)
            self.hooks.persist(True)
            self.hooks.logbook("Connection to House in Step is active; sharing "
                               f"{len(self.client.selected)} selected entities"
                               + ("; commands from My Home are allowed by the local policy."
                                  if self.executor is not None and self.executor.policy.writes_enabled
                                  else " read-only."))

    def _raise_revoked_issue(self) -> None:
        reason = self.client.state.get("revocation_reason")
        self.hooks.set_issue(ISSUE_CONNECTION_REVOKED, True,
                             variant=reason if reason in REVOCATION_VARIANTS else None)

    def _revoked(self) -> None:
        self.client.state["pairing_state"] = "revoked"
        self.hooks.persist(True)
        self._raise_revoked_issue()
        reason = REVOCATION_TEXT.get(self.client.state.get("revocation_reason") or "")
        self.hooks.logbook("House in Step ended this connection" + (f" ({reason})" if reason else "")
                           + ". Nothing is shared any more.")
        raise Terminal("revoked")

    def _snapshot(self, operation_id: str) -> dict:
        state = self.client.state
        selected = self.client.selected
        ids = [item["entity_id"] for item in selected]
        states = self.hooks.read_states(ids)
        config = self.hooks.read_config()
        if not self.client.v2:
            snapshot = build_snapshot(state, operation_id, self.client.now(), config, selected,
                                      states)
            validate_snapshot(snapshot, selected)
            return snapshot
        snapshot = build_home_model(state, operation_id, self.client.now(),
                                    self.client.policy_hash, self.client.connector, config,
                                    selected, states, self.hooks.read_home_view(ids))
        v2.validate_snapshot(snapshot, selected, state["security_opt_in"])
        return snapshot

    async def _command(self, result: dict, sent: float) -> float:
        state = self.client.state
        data = result["data"]
        if self.client.v2 and isinstance(data["command"], dict) and "command_id" in data["command"]:
            return await self._control(result, sent)
        normalize = ((lambda s: v2.selection(s, state["security_opt_in"])) if self.client.v2
                     else None)
        action, duration = validate_command(data, state, self.client.selected,
                                            result["server_issued_at"], normalize=normalize)
        operation_id = data["command"]["operation_id"]
        if action not in ALLOWED_REMOTE_ACTIONS:
            # Local policy refuses anything but a read, whatever the server says.
            await self._report(operation_id, "conflict")
            self.last_result = "refused_action"
            return POLL_IDLE_INTERVAL
        deadline = sent + duration
        state["last_operation_id"] = operation_id
        self.hooks.persist(False)
        try:
            snapshot = self._snapshot(operation_id)
        except Fault:
            _LOGGER.warning("House in Step could not build a valid inventory snapshot")
            await self._report(operation_id, "conflict")
            self.last_result = "snapshot_invalid"
            return POLL_IDLE_INTERVAL
        remaining = deadline - self.monotonic()
        if remaining <= 0.5:
            self.last_result = "lease_expired"
            return POLL_ACTIVE_INTERVAL
        reply = await self.client.inventory(operation_id, data["lease"]["lease_id"], snapshot,
                                            timeout=min(REQUEST_TIMEOUT, remaining))
        self.hooks.set_issue(ISSUE_HA_VERSION_UNSUPPORTED, False)
        self.last_result = "inventory_" + (reply["data"].get("result", "accepted")
                                          if not reply.get("receipt") else "receipt")
        return POLL_ACTIVE_INTERVAL

    async def _control(self, result: dict, sent: float) -> float:
        """ha-home-model/2.1 ``control.t1`` and ``config.*``: decide locally, act once,
        report a receipt."""
        state = self.client.state
        data = result["data"]
        try:
            command, lease, remaining = v2.control_command(data, state, result["server_issued_at"])
        except Fault as fault:
            # A command of another generation or selection is a conflict (no receipt);
            # a malformed one with valid identifiers is refused by receipt.
            refusal = self._refusable(data) if fault.code == "payload_invalid" else None
            if refusal is None:
                raise
            _LOGGER.warning("House in Step refused a malformed command (%s)", fault.code)
            command, lease = refusal
            core = {"result": "refused", "code": "local_policy", "executed_at": None,
                    "state_before": [], "state_after": []}
        else:
            state["last_operation_id"] = command["operation_id"]
            self.hooks.persist(False)
            deadline = sent + remaining
            answered = (self.executor.answered(command["command_id"], command["payload_sha256"])
                        if self.executor is not None else None)
            if answered is not None:
                core = answered  # The live lease again, or a lost receipt: never run twice.
            elif deadline - self.monotonic() <= 0.5:
                core = {"result": "expired", "code": None, "executed_at": None,
                        "state_before": [], "state_after": []}
            elif self.executor is None:
                core = {"result": "refused", "code": "local_policy", "executed_at": None,
                        "state_before": [], "state_after": []}
            else:
                core = await self.executor.execute(
                    command, timeout=min(REQUEST_TIMEOUT, deadline - self.monotonic()))
        receipt = {"operation_id": command["operation_id"], "command_id": command["command_id"],
                   "lease_id": lease["lease_id"], "payload_sha256": command["payload_sha256"],
                   **{k: core[k] for k in ("result", "code", "executed_at", "state_before",
                                           "state_after")},
                   "config": core.get("config"), "validation": core.get("validation", [])}
        await self.client.receipt(receipt, timeout=REQUEST_TIMEOUT)
        self.last_result = "command_" + core["result"]
        return POLL_ACTIVE_INTERVAL

    @staticmethod
    def _refusable(data: dict) -> tuple[dict, dict] | None:
        """Identifiers of a malformed command, enough to refuse it with a receipt."""
        command, lease = data.get("command"), data.get("lease")
        try:
            for key in ("operation_id", "command_id"):
                v2.command_uuid(command[key])
                if lease[key] != command[key]:
                    return None
            v2.command_uuid(lease["lease_id"])
            if not isinstance(command["payload_sha256"], str) or not v2.HEX64.fullmatch(
                    command["payload_sha256"]):
                return None
        except (Fault, KeyError, TypeError):
            return None
        return command, lease

    async def _report(self, operation_id: str | None, connector_state: str, *,
                      once: bool = False) -> None:
        if once and self.reported == connector_state:
            return
        try:
            await self.client.status(operation_id, connector_state, timeout=REQUEST_TIMEOUT)
            self.reported = connector_state
        except (Fault, TransportError):
            if once:
                self.reported = connector_state  # Advisory: never retry-loop a status report.
            # Best effort; the next poll reconciles any pending request.

    def _fault(self, fault: Fault) -> float:
        code = fault.code
        envelope = fault.server_issued_at is not None
        state = self.client.state
        self.last_result = code
        if code == "revoked":
            self._revoked()
        if code == "consent_renewal_required":
            # The customer's consent predates the current service edition: nothing is
            # read or sent until they renew it in My Home. Poll slowly until then.
            self.failures = 0
            self.hooks.set_issue(ISSUE_CONSENT_RENEWAL, True)
            now = self.monotonic()
            if self._renewal_since is None:
                self._renewal_since = now
            if now - self._renewal_since < CONSENT_RENEWAL_FAST_FOR:
                return CONSENT_RENEWAL_FAST
            return CONSENT_RENEWAL_INTERVAL
        if code == "sequence_conflict":
            # v2: the client adopted the server mark from the error; retry at once.
            self.failures = 0
            return POLL_ACTIVE_INTERVAL
        if (code == "expired" and envelope and state["pairing_state"] == "locally_confirmed"
                and self.client.now() >= self._customer_deadline() - CONFIRMATION_GRACE - 5):
            # The pairing window closed before the customer confirmed (v2 answers expired).
            self.hooks.set_issue(ISSUE_PAIRING_NOT_CONFIRMED, True)
            raise Terminal("pairing_not_confirmed")
        if code == "forbidden" and state["pairing_state"] == "locally_confirmed":
            # P1 servers answer forbidden while the customer has not confirmed.
            self.failures = 0
            return POLL_AWAITING_CONFIRMATION_INTERVAL
        if code == "forbidden":
            self.hooks.set_issue(ISSUE_CONNECTION_CONFLICT, True)
            return self._backoff(minimum=BACKOFF_MAX / 2)
        if code == "unsupported_ha_version":
            self.hooks.set_issue(ISSUE_HA_VERSION_UNSUPPORTED, True)
            self.failures = 0
            return POLL_IDLE_INTERVAL
        if code == "rate_limited":
            return self._backoff(minimum=fault.retry_after or BACKOFF_RATE_LIMITED)
        if code == "dependency_unavailable" and (fault.http_status is None
                                                 or 500 <= fault.http_status <= 599):
            # A server envelope or a 5xx page in front of it; a 413 or other 4xx page
            # without an envelope keeps the long backoff below.
            return self._transient(minimum=fault.retry_after or 0.0)
        if (code == "conflict" and envelope and not self.needs_resync and not self.client.v2
                and not self._resynced):
            # P1: usually a stale local high-water mark; find the server's mark once.
            self.needs_resync = True
            return POLL_ACTIVE_INTERVAL
        if code in ("conflict", "rollback_conflict", "replay", "unsupported_protocol"):
            # Never fatal: only an explicit revoked from the server ends the loop.
            # Keep polling with backoff and a repair; never claim again from here.
            if state["pending"] is not None and not envelope:
                self.local_conflicts += 1
                if self.local_conflicts > 3:
                    self.client.drop_pending()  # A journal the server keeps refusing.
                    self.local_conflicts = 0
            self.hooks.set_issue(ISSUE_CONNECTION_CONFLICT, True)
            return self._backoff(minimum=CONFLICT_MIN_BACKOFF)
        return self._backoff(minimum=fault.retry_after or 0.0)

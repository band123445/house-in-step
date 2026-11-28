"""Outbound Iconic Home realtime transport for one explicitly bound installation.

Uses the existing connector identity, command validation, local policy and durable
Executor journal. The paired owner opts in to one selected light. Hub routes its plain power
commands through this stream during the pilot.
"""
from __future__ import annotations

import asyncio
import re
import ssl
import time
from typing import Callable

import aiohttp
from yarl import URL

from .executor import Executor
from .protocol import Fault, exact, server_origin
from .protocol_v2 import control_command
from .signing import Signer

STREAM_PATH = "/v1/connector/stream"
PUBLIC_STREAM_PATH = "/api/home-assistant/v3/connector/stream"
LIVE_STATES = frozenset(("on", "off", "unknown", "unavailable"))
LIGHT = re.compile(r"light\.[a-z0-9_]{1,96}")
CHALLENGE = re.compile(r"[0-9a-f-]{36}")
SERVICES = {"light.turn_on": "on", "light.turn_off": "off"}


def _elapsed_clock() -> float:
    # Linux boottime includes time spent suspended. Check the wall-clock
    # deadline as well, including on other hosts.
    if hasattr(time, "CLOCK_BOOTTIME"):
        return time.clock_gettime(time.CLOCK_BOOTTIME)
    return time.monotonic()


class RealtimeStream:
    def __init__(
        self,
        *,
        url: str,
        binding: dict,
        signer: Signer,
        executor: Executor,
        watch_state: Callable[[list[str], Callable[[], None]], Callable[[], None]],
        tls: ssl.SSLContext | None = None,
        binding_current: Callable[[], bool] = lambda: True,
    ) -> None:
        target = URL(url)
        if (target.scheme != "wss" or not target.host or target.user is not None
                or target.password is not None or target.query_string or target.fragment
                or target.path not in (STREAM_PATH, PUBLIC_STREAM_PATH)):
            raise Fault("setup_unavailable")
        self.url = target
        self.binding = dict(exact(binding, {"installation_id", "generation",
                                            "selection_revision", "selection_hash"}))
        self.signer = signer
        self.executor = executor
        self.watch_state = watch_state
        if tls is not None and (not isinstance(tls, ssl.SSLContext) or not tls.check_hostname
                                or tls.verify_mode != ssl.CERT_REQUIRED):
            raise Fault("setup_unavailable")
        self.tls = tls
        self.binding_current = binding_current

    @staticmethod
    def public_url(origin: str) -> str:
        return str(URL(server_origin(origin)).with_scheme("wss").with_path(PUBLIC_STREAM_PATH))

    async def serve(self) -> None:
        """Run one authenticated session. The runtime owner schedules reconnects."""
        trace = aiohttp.TraceConfig()
        trace.on_request_redirect.append(self._deny_redirect)
        connector = aiohttp.TCPConnector(ssl=self.tls if self.tls is not None else True)
        timeout = aiohttp.ClientTimeout(total=8, sock_connect=4)
        async with aiohttp.ClientSession(connector=connector, trust_env=False, timeout=timeout,
                                         trace_configs=[trace]) as session:
            opened = _elapsed_clock()
            async with session.ws_connect(self.url, heartbeat=16, autoping=True,
                                          max_msg_size=8192) as wire:
                upper_bound, watch = await self._handshake(wire, opened)
                async with asyncio.timeout(1800):
                    await self._exchange(wire, upper_bound, watch)

    @staticmethod
    async def _deny_redirect(_session, _context, _params) -> None:
        raise Fault("conflict")

    async def _handshake(self, wire: aiohttp.ClientWebSocketResponse, opened: float) -> tuple[float, dict]:
        async with asyncio.timeout(4):
            challenge = exact(await wire.receive_json(), {"type", "nonce", "server_issued_at"})
            nonce, issued = challenge["nonce"], challenge["server_issued_at"]
            if (challenge["type"] != "challenge" or not isinstance(nonce, str) or not CHALLENGE.fullmatch(nonce)
                    or type(issued) is not int or issued <= 0):
                raise Fault("payload_invalid")
            await wire.send_json({"type": "hello", **self.binding,
                                  "signature": self.signer.realtime_proof(nonce, self.binding)})
            ready = exact(await wire.receive_json(), {"type", "watch"})
            if ready["type"] != "ready":
                raise Fault("forbidden")
            # Count the handshake time against every lease. Round server
            # seconds upward and leave headroom for bounded clock drift.
            return issued + 2 - opened, ready["watch"]

    @staticmethod
    def _watch(raw: dict, prior: str | None = None) -> tuple[str, int, str]:
        frame = exact(raw, {"type", "entity_ids", "expires_at", "view_id"})
        selected, until, view = frame["entity_ids"], frame["expires_at"], frame["view_id"]
        if (frame["type"] != "watch" or not isinstance(selected, list)
                or len(selected) != 1 or not isinstance(selected[0], str)
                or not LIGHT.fullmatch(selected[0]) or (prior is not None and selected[0] != prior)
                or type(until) is not int or until < 0
                or not isinstance(view, str) or not CHALLENGE.fullmatch(view)):
            raise Fault("payload_invalid")
        return selected[0], until, view

    async def _exchange(self, wire: aiohttp.ClientWebSocketResponse, upper_bound: float,
                        initial_watch: dict) -> None:
        changed = asyncio.Event()
        entity, until, view = self._watch(initial_watch)
        if not self._allowed(entity):
            raise Fault("forbidden")

        def window():
            return until, view
        unwatch = self.watch_state([entity], changed.set)
        try:
            async with asyncio.TaskGroup() as tasks:
                outgoing = tasks.create_task(self._publish(wire, changed, entity, window, upper_bound))
                try:
                    async for message in wire:
                        if not self.binding_current():
                            return
                        if message.type != aiohttp.WSMsgType.TEXT:
                            raise Fault("payload_invalid")
                        frame = message.json()
                        if isinstance(frame, dict) and frame.get("type") == "watch":
                            _, updated_until, updated_view = self._watch(frame, entity)
                            if updated_until > until:
                                until, view = updated_until, updated_view
                                changed.set()
                            continue
                        frame = exact(frame, {"type", "command", "lease", "server_issued_at"})
                        if frame.pop("type") != "command":
                            raise Fault("payload_invalid")
                        await wire.send_json(await self._execute(frame, upper_bound, entity))
                finally:
                    outgoing.cancel()
        finally:
            unwatch()

    async def _publish(self, wire: aiohttp.ClientWebSocketResponse, changed: asyncio.Event,
                       entity: str, window: Callable[[], tuple[int, str]], upper_bound: float) -> None:
        previous = None
        sampled_at = heartbeat_at = _elapsed_clock() - 15
        while self.binding_current():
            changed.clear()
            now = _elapsed_clock()
            view_until, view = window()
            sampled_wall = time.time()
            if view_until > max(sampled_wall, now + upper_bound) and self._allowed(entity):
                current = self.executor.ports.read_state(entity) or {}
                state = current.get("state", "unknown")
                if not isinstance(state, str) or state not in LIVE_STATES:
                    state = "unknown"
                if previous != (view, state) or now - sampled_at >= 2:
                    await wire.send_json({"type": "state", "entity_id": entity, "state": state,
                                          "view_id": view, "observed_at_ms": int(sampled_wall * 1000)})
                    previous, sampled_at = (view, state), now
            else:
                previous = None
            if now - heartbeat_at >= 15:
                await wire.send_json({"type": "heartbeat"})
                heartbeat_at = now
            try:
                await asyncio.wait_for(changed.wait(), timeout=2)
            except TimeoutError:
                pass
        await wire.close()

    def _allowed(self, entity: str) -> bool:
        return (self.binding_current() and self.executor.running and entity in self.executor.policy.selection
                and self.executor.policy.allowed(entity))

    async def _execute(self, frame: dict, upper_bound: float, pilot_entity: str) -> dict:
        issued = frame.pop("server_issued_at")
        command, lease, remaining = control_command(frame, self.binding, issued)
        payload = exact(command["payload"], {"service", "data", "entity_ids"})
        ids, service = payload["entity_ids"], payload["service"]
        if (command["action"] != "control.t1" or not isinstance(service, str)
                or service not in SERVICES or payload["data"] != {} or not isinstance(ids, list)
                or len(ids) != 1 or not isinstance(ids[0], str) or not LIGHT.fullmatch(ids[0])):
            raise Fault("payload_invalid")
        output = {"type": "receipt", "operation_id": command["operation_id"],
                  "lease_id": lease["lease_id"], "result": "refused"}
        expires = min(lease["expires_at"], command["expires_at"])
        # A frame buffered behind a prior effect or while asleep keeps its
        # original deadline, rather than receiving a new execution window.
        def effect_budget() -> float:
            if not self._allowed(ids[0]):
                return 0
            return expires - max(time.time(), _elapsed_clock() + upper_bound)

        if ids[0] != pilot_entity or effect_budget() <= 0.5:
            return output
        result = await self.executor.execute(command, timeout=remaining, effect_budget=effect_budget)
        observed = next((item["state"] for item in result["state_after"]
                         if item["entity_id"] == ids[0] and item["state"] in LIVE_STATES), None)
        if observed is not None:
            output["observed_state"] = observed
        if result["result"] == "executed":
            output["result"] = ("confirmed" if result["code"] is None and observed == SERVICES[service]
                                else "unconfirmed")
        elif result["result"] == "failed":
            output["result"] = "unknown"
        return output

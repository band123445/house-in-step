"""One local Store writer; snapshots are captured after acquiring its lock."""
from __future__ import annotations

import asyncio
import contextlib

from .ha_bridge import snapshot_of


class StateStore:
    def __init__(self, hass, store, state: dict, delay: float) -> None:
        self.hass, self.store, self.state, self.delay = hass, store, state, delay
        self.lock = asyncio.Lock()
        self.tasks: set = set()
        self.timer = None
        self.closed = False
        self.failed = lambda: None

    async def save(self) -> None:
        async with self.lock:
            try:
                # Never queue a stale snapshot behind a newer hold or command journal.
                await self.store.async_save(snapshot_of(self.state))
            except Exception:
                self.failed()
                raise

    def schedule(self, important: bool) -> None:
        if self.closed:
            return
        if important:
            if self.timer is not None:
                self.timer.cancel()
                self.timer = None
            self._start()
        elif self.timer is None:
            self.timer = asyncio.get_running_loop().call_later(self.delay, self._start)

    def _start(self) -> None:
        self.timer = None
        if self.closed:
            return
        task = self.hass.async_create_task(self._quiet_save(), "Iconic Home save state")
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def _quiet_save(self) -> None:
        try:
            await self.save()
        except Exception:
            pass  # The registered local guard fails closed; no private payload is logged.

    async def close(self) -> None:
        self.closed = True
        if self.timer is not None:
            self.timer.cancel()
            self.timer = None
        for task in list(self.tasks):
            with contextlib.suppress(asyncio.CancelledError):
                await task
        await self.save()

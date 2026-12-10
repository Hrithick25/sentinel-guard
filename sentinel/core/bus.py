"""
SENTINEL Core — In-process event bus
=====================================
Small async pub/sub used to fan verdicts and actions out to the dashboard
WebSocket, notifiers and the store without coupling them to the detection path.

Design choices for a security service:
* bounded queue; on overflow the OLDEST message is dropped (and counted) so
  producers never block the detection path;
* a slow or crashing subscriber cannot stall or kill the bus.
"""
from __future__ import annotations

import asyncio
import inspect
import itertools
import logging
from typing import Any, Callable, Dict, Optional, Tuple

logger = logging.getLogger("sentinel.core.bus")

Handler = Callable[[Any], Any]
Predicate = Callable[[Any], bool]


class EventBus:
    def __init__(self, maxsize: int = 10_000, handler_timeout: float = 5.0):
        self._maxsize = maxsize
        self._handler_timeout = handler_timeout
        self._subs: Dict[str, Dict[int, Tuple[Handler, Optional[Predicate]]]] = {}
        self._ids = itertools.count(1)
        self._queue: Optional[asyncio.Queue] = None
        self._task: Optional[asyncio.Task] = None
        self.published = 0
        self.delivered = 0
        self.dropped = 0
        self.handler_errors = 0

    # ── subscription ──────────────────────────────────────────────────────────
    def subscribe(self, topic: str, handler: Handler, predicate: Optional[Predicate] = None) -> int:
        sid = next(self._ids)
        self._subs.setdefault(topic, {})[sid] = (handler, predicate)
        return sid

    def unsubscribe(self, sub_id: int) -> None:
        for subs in self._subs.values():
            subs.pop(sub_id, None)

    # ── publishing ────────────────────────────────────────────────────────────
    def _q(self) -> asyncio.Queue:
        if self._queue is None:
            self._queue = asyncio.Queue(maxsize=self._maxsize)
        return self._queue

    def publish_nowait(self, topic: str, message: Any) -> None:
        q = self._q()
        if q.full():
            try:
                q.get_nowait()
                q.task_done()
                self.dropped += 1
            except asyncio.QueueEmpty:  # pragma: no cover
                pass
        q.put_nowait((topic, message))
        self.published += 1

    async def publish(self, topic: str, message: Any) -> None:
        self.publish_nowait(topic, message)

    # ── lifecycle ─────────────────────────────────────────────────────────────
    async def start(self) -> None:
        if self._task is None or self._task.done():
            self._q()
            self._task = asyncio.create_task(self._run(), name="sentinel-event-bus")

    async def stop(self, *, drain: bool = True) -> None:
        if self._task is None:
            return
        if drain and self._queue is not None:
            await self._queue.join()
        self._task.cancel()
        try:
            await self._task
        except asyncio.CancelledError:
            pass
        self._task = None

    async def join(self) -> None:
        """Wait until everything published so far has been delivered (useful in tests)."""
        if self._queue is not None:
            await self._queue.join()

    async def _run(self) -> None:
        q = self._q()
        while True:
            topic, message = await q.get()
            try:
                for handler, predicate in list(self._subs.get(topic, {}).values()):
                    try:
                        if predicate is not None and not predicate(message):
                            continue
                        out = handler(message)
                        if inspect.isawaitable(out):
                            await asyncio.wait_for(out, timeout=self._handler_timeout)
                        self.delivered += 1
                    except Exception as exc:  # noqa: BLE001
                        self.handler_errors += 1
                        logger.error("Bus handler for '%s' failed: %s", topic, exc)
            finally:
                q.task_done()

"""
SENTINEL Core — SecurityEngine
===============================
Wires the pieces together for the standalone service:

    submit(event) → pipeline.evaluate → store.append → bus.publish("verdict")
                                      → response.handle → store/bus ("action")

Persistence, publishing and response failures are logged and never prevent the
verdict from being returned: detection must not depend on its own plumbing.
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any, Iterable, Optional

from sentinel.core.actions import ActionExecutor
from sentinel.core.detectors import DetectorRegistry
from sentinel.core.events import SecurityEvent
from sentinel.core.pipeline import DetectionPipeline, WeightProvider
from sentinel.core.policy import LocalPolicy
from sentinel.core.response import ResponseEngine
from sentinel.core.verdict import Verdict

logger = logging.getLogger("sentinel.core.engine")


class SecurityEngine:
    def __init__(
        self,
        registry: Optional[DetectorRegistry] = None,
        *,
        policy: Optional[LocalPolicy] = None,
        store: Any = None,
        bus: Any = None,
        executors: Iterable[ActionExecutor] = (),
        dry_run: bool = True,
        weight_provider: Optional[WeightProvider] = None,
    ):
        self.registry = registry or DetectorRegistry()
        self.policy = policy or LocalPolicy()
        self.store = store
        self.bus = bus
        self.pipeline = DetectionPipeline(self.registry, policy=self.policy, weight_provider=weight_provider)
        self.response = ResponseEngine(self.policy, executors=executors, dry_run=dry_run, bus=bus, store=store)

    async def submit(self, event: SecurityEvent) -> Verdict:
        verdict = await self.pipeline.evaluate(event)

        if self.store is not None:
            try:
                await asyncio.to_thread(self.store.append_verdict, verdict)
            except Exception as exc:  # noqa: BLE001
                logger.error("Could not persist verdict %s: %s", event.event_id, exc)
        if self.bus is not None:
            self.bus.publish_nowait("verdict", verdict)
        try:
            await self.response.handle(verdict)
        except Exception as exc:  # noqa: BLE001
            logger.error("Response handling failed for %s: %s", event.event_id, exc)
        return verdict

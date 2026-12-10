"""
SENTINEL Core — Detector framework
===================================
``Detector`` is the unit of detection for every protection domain. The 19
existing LLM agents run unchanged through ``LegacyAgentAdapter``; new web,
endpoint and network detectors implement ``Detector`` directly.

Detectors return the existing ``AgentResult`` model, so scores, flags and vetoes
feed the same aggregator, circuit breaker and audit trail as before.
"""
from __future__ import annotations

import asyncio
import logging
import time
from abc import ABC, abstractmethod
from typing import Any, Awaitable, Callable, Dict, Iterable, List, Optional, Sequence

from sentinel.core.events import LLM_KINDS, SecurityEvent
from sentinel.models import AgentResult

logger = logging.getLogger("sentinel.core.detectors")

DEFAULT_TIMEOUT_S = 0.5


# ── Failure isolation ─────────────────────────────────────────────────────────

def degraded_result(name: str, reason: str) -> AgentResult:
    """Neutral result for a detector that timed out or crashed (never blocks, always visible)."""
    return AgentResult(
        agent_name=name, score=0.0, flagged=False,
        metadata={"error": reason, "degraded": True},
    )


async def guarded(
    name: str,
    factory: Callable[[], Awaitable[AgentResult]],
    timeout: float,
) -> AgentResult:
    """Run one detector coroutine with a timeout; a failure becomes a degraded result."""
    try:
        return await asyncio.wait_for(factory(), timeout=timeout)
    except asyncio.TimeoutError:
        logger.warning("Detector %s timed out", name)
        return degraded_result(name, "timeout")
    except Exception as exc:  # noqa: BLE001 — one bad detector must not take the pipeline down
        logger.error("Detector %s crashed: %s", name, exc)
        return degraded_result(name, str(exc))


async def run_agents(agents: Sequence[Any], req: Any, *, timeout: float = DEFAULT_TIMEOUT_S) -> List[AgentResult]:
    """
    Run legacy ``SentinelAgent`` objects concurrently against a ``SentinelRequest``.
    Replaces the identical ``_run_agent`` closure the gateway used to define in each route.
    """
    return list(await asyncio.gather(
        *[guarded(a.agent_name, lambda a=a: a.analyze(req), timeout) for a in agents]
    ))


# ── Detector base class ───────────────────────────────────────────────────────

class Detector(ABC):
    """Base class for all detectors."""

    name: str = ""
    domain: str = "generic"               # llm | web | endpoint | network | ...
    kinds: frozenset = frozenset()        # EventKind values this detector understands
    timeout_s: float = DEFAULT_TIMEOUT_S
    flag_threshold: float = 0.5

    def applies_to(self, event: SecurityEvent) -> bool:
        return event.kind in self.kinds

    @abstractmethod
    async def analyze(self, event: SecurityEvent) -> AgentResult:
        ...

    def result(self, score: float, *, flagged: Optional[bool] = None, veto: bool = False,
               **metadata: Any) -> AgentResult:
        """Convenience constructor so detectors don't repeat boilerplate."""
        score = max(0.0, min(1.0, float(score)))
        return AgentResult(
            agent_name=self.name, score=score,
            flagged=(score >= self.flag_threshold) if flagged is None else flagged,
            veto=veto, metadata=metadata,
        )


class LegacyAgentAdapter(Detector):
    """Expose an existing ``SentinelAgent`` (analyze(SentinelRequest)) as a Detector."""

    domain = "llm"
    kinds = LLM_KINDS

    def __init__(self, agent: Any):
        self._agent = agent
        self.name = agent.agent_name

    async def analyze(self, event: SecurityEvent) -> AgentResult:
        return await self._agent.analyze(event.to_sentinel_request())


# ── Registry ──────────────────────────────────────────────────────────────────

class DetectorRegistry:
    """Holds detectors and selects the ones that apply to an event."""

    def __init__(self, detectors: Iterable[Detector] = ()):
        self._detectors: Dict[str, Detector] = {}
        for d in detectors:
            self.register(d)

    def register(self, detector: Detector) -> Detector:
        if not detector.name:
            raise ValueError(f"{type(detector).__name__} has no name")
        if detector.name in self._detectors:
            raise ValueError(f"detector '{detector.name}' is already registered")
        self._detectors[detector.name] = detector
        return detector

    def unregister(self, name: str) -> None:
        self._detectors.pop(name, None)

    def get(self, name: str) -> Optional[Detector]:
        return self._detectors.get(name)

    def names(self) -> List[str]:
        return sorted(self._detectors)

    def for_event(self, event: SecurityEvent) -> List[Detector]:
        return [d for d in list(self._detectors.values()) if d.applies_to(event)]

    def by_domain(self, domain: str) -> List[Detector]:
        return [d for d in self._detectors.values() if d.domain == domain]

    def __len__(self) -> int:
        return len(self._detectors)

    def __contains__(self, name: str) -> bool:
        return name in self._detectors

    def register_legacy_agents(self, agents: Iterable[Any]) -> None:
        """Register the existing LLM agent mesh (see ``sentinel.agents.build_agent_mesh``)."""
        for agent in agents:
            self.register(LegacyAgentAdapter(agent))


async def run_detectors(
    detectors: Sequence[Detector],
    event: SecurityEvent,
    *,
    timeout: Optional[float] = None,
) -> List[AgentResult]:
    """Run detectors concurrently with per-detector timeout and failure isolation."""

    async def _one(d: Detector) -> AgentResult:
        t0 = time.perf_counter()
        res = await guarded(d.name, lambda: d.analyze(event), timeout or d.timeout_s)
        if not res.latency_ms:
            res.latency_ms = (time.perf_counter() - t0) * 1000.0
        if res.agent_name != d.name:      # keep audit trail attributable to the registered name
            res.agent_name = d.name
        return res

    return list(await asyncio.gather(*[_one(d) for d in detectors]))

"""
SENTINEL Core — Detection pipeline
===================================
event → applicable detectors (parallel, isolated) → weighted aggregate →
veto / threshold decision → shadow-mode handling → Verdict.

This is the domain-agnostic version of what ``/v1/chat`` does for LLM traffic.
It performs no I/O of its own (persistence, bus and response live in
``SecurityEngine``), which keeps it fast and easy to test.
"""
from __future__ import annotations

import inspect
import logging
import time
from typing import Any, Awaitable, Callable, Mapping, Optional, Sequence, Union

from sentinel.core.actions import DECISION_TO_ACTION
from sentinel.core.aggregation import compute_aggregate
from sentinel.core.decision import decide_by_thresholds
from sentinel.core.detectors import Detector, DetectorRegistry, run_detectors
from sentinel.core.events import SecurityEvent, Severity
from sentinel.core.policy import LocalPolicy
from sentinel.core.verdict import Verdict
from sentinel.models import Decision

logger = logging.getLogger("sentinel.core.pipeline")

WeightProvider = Callable[[SecurityEvent], Union[Mapping[str, float], Awaitable[Mapping[str, float]]]]


class DetectionPipeline:
    def __init__(
        self,
        registry: DetectorRegistry,
        *,
        policy: Optional[LocalPolicy] = None,
        weight_provider: Optional[WeightProvider] = None,
    ):
        self.registry = registry
        self.policy = policy or LocalPolicy()
        self._weight_provider = weight_provider

    async def _weights(self, event: SecurityEvent, detectors: Sequence[Detector]) -> Mapping[str, float]:
        if self._weight_provider is None:
            # Uniform prior 1/N — identical to RiskAggregator's defaults for the 19-agent mesh.
            return {d.name: 1.0 / len(detectors) for d in detectors}
        w: Any = self._weight_provider(event)
        if inspect.isawaitable(w):
            w = await w
        return w or {}

    async def evaluate(self, event: SecurityEvent, *, policy: Optional[LocalPolicy] = None) -> Verdict:
        t0 = time.perf_counter()
        policy = policy or self.policy
        detectors = self.registry.for_event(event)

        if not detectors:
            return Verdict(
                event=event, decision=Decision.ALLOW, action=DECISION_TO_ACTION[Decision.ALLOW],
                score=0.0, severity=Severity.INFO, unscanned=True,
                explanation=f"No detector is registered for '{event.kind.value}' events — allowed unscanned.",
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )

        results = await run_detectors(detectors, event)
        agg = compute_aggregate(results, await self._weights(event, detectors))
        tp = policy.tenant_policy(event.kind)
        degraded = [r.agent_name for r in results if r.metadata.get("degraded")]

        veto = next((r.agent_name for r in results if r.veto), None)
        if veto:
            decision, trigger = Decision.BLOCK, veto
        elif degraded and len(degraded) == len(results) and event.kind in policy.fail_closed_kinds:
            decision, trigger = Decision.BLOCK, "coverage_failure"
        else:
            decision, trigger = decide_by_thresholds(agg.score, results, tp)

        intended = decision
        shadow_override = False
        if policy.shadow_mode and decision == Decision.BLOCK:
            decision, shadow_override = Decision.ALLOW, True

        lines = []
        if shadow_override:
            lines.append("Shadow mode: BLOCK was recorded but not enforced.")
        if trigger == "coverage_failure":
            lines.append("All detectors failed for this event type; blocked because the policy is fail-closed.")
        elif trigger:
            r = next((x for x in results if x.agent_name == trigger), None)
            if r:
                reason = r.metadata.get("reason") or r.metadata.get("rule") or "pattern match"
                lines.append(f"Triggered by {trigger} with {int(r.score * 100)}% confidence. Primary factor: {reason}.")
            else:
                lines.append(f"Triggered by {trigger} due to threshold breach.")
        else:
            lines.append("Permitted. No critical threat detected.")
        if agg.quorum_triggered:
            lines.append(f"Quorum: {agg.flagged_count} detectors flagged this event.")
        if degraded:
            lines.append(f"Degraded detectors (timeout/error): {', '.join(degraded)}")

        return Verdict(
            event=event, decision=decision, intended_decision=intended,
            action=DECISION_TO_ACTION[decision], score=agg.score,
            severity=Severity.from_score(agg.score, veto=bool(veto) or trigger == "coverage_failure"),
            triggering_detector=trigger, results=results, weights=agg.weights,
            shadow_override=shadow_override, quorum_triggered=agg.quorum_triggered,
            degraded=degraded, latency_ms=(time.perf_counter() - t0) * 1000.0,
            explanation="\n".join(lines),
        )

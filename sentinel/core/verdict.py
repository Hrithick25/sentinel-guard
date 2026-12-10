"""SENTINEL Core — Verdict: the outcome of evaluating one SecurityEvent."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Dict, List, Optional

from pydantic import BaseModel, Field

from sentinel.core.actions import Action
from sentinel.core.events import SecurityEvent, Severity
from sentinel.models import AgentResult, Decision


class Verdict(BaseModel):
    event: SecurityEvent
    decision: Decision                      # what is enforced (after shadow mode)
    intended_decision: Optional[Decision] = None   # what policy decided before shadow mode
    action: Action
    score: float
    severity: Severity
    triggering_detector: Optional[str] = None
    results: List[AgentResult] = Field(default_factory=list)
    weights: Dict[str, float] = Field(default_factory=dict)
    shadow_override: bool = False
    quorum_triggered: bool = False
    unscanned: bool = False                 # no detector applied to this event kind
    degraded: List[str] = Field(default_factory=list)   # detectors that timed out / crashed
    latency_ms: float = 0.0
    explanation: str = ""
    evaluated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def flagged(self) -> List[str]:
        return [r.agent_name for r in self.results if r.flagged]

    @property
    def vetoed(self) -> List[str]:
        return [r.agent_name for r in self.results if r.veto]

    def model_post_init(self, __context) -> None:  # noqa: D401
        if self.intended_decision is None:
            self.intended_decision = self.decision

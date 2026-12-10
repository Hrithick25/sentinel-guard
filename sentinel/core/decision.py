"""
SENTINEL Core — Decision logic
===============================
* ``decide_by_thresholds`` — the three-level gate used by ``CircuitBreaker``
  (kept dependency-free so ``sentinel.core`` imports with only pydantic).
* ``decide_llm_request`` — the veto / ML-scorer / circuit-breaker precedence that
  used to be written inline in ``/v1/chat``, extracted verbatim so it can be tested
  and reused. Behaviour is pinned by tests/test_legacy_parity.py.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Optional, Sequence, Tuple

from sentinel.models import AgentResult, Decision, TenantPolicy

logger = logging.getLogger("sentinel.gateway")


def decide_by_thresholds(
    score: float,
    results: Sequence[AgentResult],
    policy: TenantPolicy,
) -> Tuple[Decision, Optional[str]]:
    """score < lower → ALLOW · lower ≤ score < upper → REWRITE (or BLOCK) · score ≥ upper → BLOCK."""
    flagged = [r for r in results if r.flagged]
    trigger = max(flagged, key=lambda r: r.score).agent_name if flagged else None
    if score >= policy.upper_threshold:
        return Decision.BLOCK, trigger
    if score >= policy.lower_threshold:
        return (Decision.REWRITE if policy.allow_rewrite else Decision.BLOCK), trigger
    return Decision.ALLOW, None


@dataclass
class LLMDecision:
    decision: Decision
    triggering_agent: Optional[str]
    final_score: float
    shadow_override: bool


def decide_llm_request(
    agent_results: Sequence[AgentResult],
    ml_score: float,
    aggregate_score: float,
    policy: TenantPolicy,
    breaker: Any,
) -> LLMDecision:
    """
    Precedence (unchanged from the original /v1/chat implementation):
      1. any agent veto                         → BLOCK
      2. ML risk score ≥ upper_threshold         → BLOCK  (trigger "ml_risk_scorer")
      3. ML risk score ≥ lower_threshold & rewrite allowed → REWRITE
      4. otherwise the circuit breaker decides on max(aggregate, ml)
      5. shadow mode turns BLOCK into ALLOW (audit only)
    """
    final_score = max(aggregate_score, ml_score)

    triggering_agent = next((r.agent_name for r in agent_results if r.veto), None)
    if triggering_agent:
        decision = Decision.BLOCK
    elif ml_score >= policy.upper_threshold:
        decision = Decision.BLOCK
        triggering_agent = "ml_risk_scorer"
    elif ml_score >= policy.lower_threshold and policy.allow_rewrite:
        decision = Decision.REWRITE
        triggering_agent = "ml_risk_scorer"
    else:
        cb_decision, cb_trigger = breaker.decide(final_score, list(agent_results), policy)
        decision = cb_decision
        triggering_agent = triggering_agent or cb_trigger

    shadow_override = False
    if policy.shadow_mode and decision == Decision.BLOCK:
        logger.warning("Shadow Mode active: Overriding BLOCK to ALLOW for audit-only")
        decision = Decision.ALLOW
        shadow_override = True

    return LLMDecision(decision, triggering_agent, final_score, shadow_override)

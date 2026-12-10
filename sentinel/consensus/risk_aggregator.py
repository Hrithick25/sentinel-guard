"""
SENTINEL Consensus — Risk Aggregator (formerly BayesianConsensus)
==================================================================
Aggregates per-agent scores into a single threat score using a
weighted ensemble voting model.

Enterprise framing: "If N of M agents flag this, block it."
Replaces the Bayesian terminology with clear, saleable language.

Weights are stored in Redis per-tenant and updated via human feedback:
  - Human marks a BLOCK as false positive → reduce weight of triggering agent
  - Human confirms a BLOCK was correct → increase weight

v4: Renamed from BayesianConsensus → RiskAggregator for clarity.
    Added veto-count logging, quorum check (3-of-N rule visible in metadata).
    Agent count bumped to 19 with new agents.
"""
from __future__ import annotations

import logging
from typing import Optional

from sentinel.core.aggregation import compute_aggregate
from sentinel.models import AgentResult
from sentinel.storage.redis_client import get_agent_weights

logger = logging.getLogger("sentinel.consensus")

# Agents that are pure taggers or anomaly detectors — give near-zero threat weight
_STATIC_OVERRIDES = {
    "ComplianceTagger": 0.01,          # Pure tagger — no threat score
    "LocaleComplianceRouter": 0.05,    # Routing concern, lower weight
}

# Kept for backwards compatibility with code that imports these names. The aggregator no
# longer uses them: an agent without a stored weight now gets the mean of the known weights
# (== 1/19 for the stock mesh) — see sentinel.core.aggregation.compute_aggregate.
_AGENT_COUNT = 19   # v4: 7 (v1) + 5 (v2) + 3 (v3) + 4 (v4 new agents)
_DEFAULT_WEIGHT = 1.0 / _AGENT_COUNT

# Quorum threshold: if >= N agents flag a request, escalate risk
_QUORUM_THRESHOLD = 3


class RiskAggregator:
    """
    Multi-Agent Consensus / Risk Aggregator.

    Runs weighted ensemble voting across all agents. If >= QUORUM_THRESHOLD
    agents flag the request, the minimum aggregate score is raised to 0.65
    (strong signal that something is wrong even if individual scores are low).
    """

    async def aggregate(
        self,
        results: list[AgentResult],
        tenant_id: str,
    ) -> tuple[float, dict[str, float]]:
        """
        Returns:
          aggregate_score : float in [0, 1]
          weights         : dict[agent_name → effective_weight]  (for audit trail)
        """
        # Load per-tenant weights from Redis
        weights = await get_agent_weights(tenant_id)

        # Pure scoring: static overrides, normalisation, weighted vote, quorum floor
        info = compute_aggregate(
            results, weights,
            overrides=_STATIC_OVERRIDES, quorum_threshold=_QUORUM_THRESHOLD,
        )

        if info.quorum_triggered:
            logger.info(
                "Quorum triggered: %d agents flagged — floor raised to 0.65",
                info.flagged_count,
            )

        logger.debug(
            "RiskAggregator: score=%.4f | agents=%d | flagged=%d | vetoes=%d | agent_scores=%s",
            info.score,
            len(results),
            info.flagged_count,
            info.veto_count,
            {r.agent_name: round(r.score, 3) for r in results},
        )

        return info.score, info.weights


# Backwards-compatibility alias — old code that imports BayesianConsensus still works
BayesianConsensus = RiskAggregator

"""
SENTINEL Core — Score aggregation
==================================
Pure (I/O-free) implementation of the weighted-ensemble vote that
``RiskAggregator`` has always used, so the same maths can score any detector
domain (LLM, web, endpoint, network) and can be unit-tested without Redis.

Behaviour is identical to the original ``RiskAggregator.aggregate`` for the
19-agent LLM mesh. The one deliberate generalisation: a detector that has no
stored weight now receives the *mean* weight of the known detectors instead of
a hard-coded ``1/19``. With 19 weights that is exactly 1/19 (so nothing changes
today), but it stays correct when a different number of detectors is registered.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Iterable, Mapping, Optional

from sentinel.models import AgentResult

# Pure taggers / routers carry (almost) no threat weight.
STATIC_OVERRIDES: Dict[str, float] = {
    "ComplianceTagger": 0.01,
    "LocaleComplianceRouter": 0.05,
}

QUORUM_THRESHOLD = 3     # this many flagged detectors ...
QUORUM_FLOOR = 0.65      # ... raises the aggregate to at least this


@dataclass
class AggregateInfo:
    score: float
    weights: Dict[str, float]
    flagged_count: int = 0
    veto_count: int = 0
    quorum_triggered: bool = False
    default_weight: float = 0.0
    scores: Dict[str, float] = field(default_factory=dict)


def normalise_weights(
    weights: Mapping[str, float],
    overrides: Optional[Mapping[str, float]] = None,
) -> Dict[str, float]:
    w = dict(weights)
    for name, override in (STATIC_OVERRIDES if overrides is None else overrides).items():
        if name in w:
            w[name] = override
    total = sum(w.values())
    if total > 0:
        w = {k: v / total for k, v in w.items()}
    return w


def compute_aggregate(
    results: Iterable[AgentResult],
    weights: Optional[Mapping[str, float]] = None,
    *,
    overrides: Optional[Mapping[str, float]] = None,
    quorum_threshold: int = QUORUM_THRESHOLD,
    quorum_floor: float = QUORUM_FLOOR,
) -> AggregateInfo:
    results = list(results)
    w = normalise_weights(weights or {}, overrides)

    if w:
        default_weight = 1.0 / len(w)
    elif results:
        default_weight = 1.0 / len(results)
    else:
        default_weight = 0.0

    weighted_sum = used_weight = 0.0
    flagged = vetoes = 0
    for r in results:
        rw = w.get(r.agent_name, default_weight)
        weighted_sum += r.score * rw
        used_weight += rw
        flagged += bool(r.flagged)
        vetoes += bool(getattr(r, "veto", False))

    score = weighted_sum / used_weight if used_weight > 0 else 0.0
    score = max(0.0, min(1.0, score))

    quorum = flagged >= quorum_threshold
    if quorum:
        score = max(score, quorum_floor)

    return AggregateInfo(
        score=score,
        weights=w,
        flagged_count=flagged,
        veto_count=vetoes,
        quorum_triggered=quorum,
        default_weight=default_weight,
        scores={r.agent_name: r.score for r in results},
    )

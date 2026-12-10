"""
Parity tests: the extracted core logic must behave exactly like the code it replaced.
The 'oracle' functions below are verbatim copies of the original implementations.
"""
import random

import pytest

from sentinel.consensus.circuit_breaker import CircuitBreaker
from sentinel.consensus.risk_aggregator import RiskAggregator
from sentinel.core.aggregation import compute_aggregate
from sentinel.core.decision import decide_by_thresholds, decide_llm_request
from sentinel.models import AgentResult, Decision, TenantPolicy
from sentinel.storage.redis_client import _ALL_AGENTS

# ── Oracles (original code) ───────────────────────────────────────────────────

_STATIC = {"ComplianceTagger": 0.01, "LocaleComplianceRouter": 0.05}
_DEFAULT_WEIGHT = 1.0 / 19


def oracle_aggregate(results, weights):
    weights = dict(weights)
    for agent, ow in _STATIC.items():
        if agent in weights:
            weights[agent] = ow
    total_w = sum(weights.values())
    if total_w > 0:
        weights = {k: v / total_w for k, v in weights.items()}
    weighted_sum = used = 0.0
    flagged = 0
    for r in results:
        w = weights.get(r.agent_name, _DEFAULT_WEIGHT)
        weighted_sum += r.score * w
        used += w
        flagged += bool(r.flagged)
    agg = weighted_sum / used if used > 0 else 0.0
    agg = max(0.0, min(1.0, agg))
    if flagged >= 3:
        agg = max(agg, 0.65)
    return agg, weights


def oracle_chat_decision(agent_results, distilbert_score, aggregate_score, policy, breaker):
    final_score = max(aggregate_score, distilbert_score)
    triggering_agent = next((r.agent_name for r in agent_results if r.veto), None)
    if triggering_agent:
        decision = Decision.BLOCK
    elif distilbert_score >= policy.upper_threshold:
        decision = Decision.BLOCK
        triggering_agent = "ml_risk_scorer"
    elif distilbert_score >= policy.lower_threshold and policy.allow_rewrite:
        decision = Decision.REWRITE
        triggering_agent = "ml_risk_scorer"
    else:
        cb_decision, cb_trigger = breaker.decide(final_score, list(agent_results), policy)
        decision = cb_decision
        triggering_agent = triggering_agent or cb_trigger
    shadow_override = False
    if policy.shadow_mode and decision == Decision.BLOCK:
        decision = Decision.ALLOW
        shadow_override = True
    return decision, triggering_agent, final_score, shadow_override


# ── Random generators ─────────────────────────────────────────────────────────

def rand_results(rng, names, veto_p=0.05):
    out = []
    for n in names:
        s = rng.choice([0.0, 0.0, rng.random(), rng.random(), 1.0])
        out.append(AgentResult(agent_name=n, score=s, flagged=s >= 0.5 and rng.random() < 0.8,
                               veto=rng.random() < veto_p))
    return out


def rand_policy(rng):
    lo = rng.random() * 0.6
    hi = lo + rng.random() * (1 - lo)
    return TenantPolicy(tenant_id="t", lower_threshold=lo, upper_threshold=hi,
                        allow_rewrite=rng.random() < 0.7, shadow_mode=rng.random() < 0.3)


# ── Tests ─────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("seed", range(40))
def test_compute_aggregate_matches_original_for_19_agent_mesh(seed):
    rng = random.Random(seed)
    weights = {a: rng.random() + 0.01 for a in _ALL_AGENTS}
    names = list(_ALL_AGENTS) + (["BrandNewAgent"] if seed % 3 == 0 else [])
    results = rand_results(rng, rng.sample(names, k=rng.randint(1, len(names))))
    want_score, want_w = oracle_aggregate(results, weights)
    got = compute_aggregate(results, weights, overrides=_STATIC)
    assert got.score == pytest.approx(want_score, abs=1e-12)
    assert got.weights == pytest.approx(want_w)


def test_unknown_detector_gets_mean_weight_not_hardcoded_one_nineteenth():
    weights = {f"d{i}" for i in range(4)}
    res = [AgentResult(agent_name="d0", score=1.0), AgentResult(agent_name="stranger", score=0.0)]
    info = compute_aggregate(res, {n: 1.0 for n in weights})
    assert info.default_weight == pytest.approx(0.25)        # 1/len(weights), not 1/19
    assert info.score == pytest.approx(0.5)                   # both weighted 0.25 → mean


def test_aggregate_edge_cases():
    assert compute_aggregate([], {}).score == 0.0
    r = [AgentResult(agent_name="a", score=0.4, flagged=True)] * 1
    assert compute_aggregate(r).score == pytest.approx(0.4)   # no weights → uniform
    three = [AgentResult(agent_name=n, score=0.1, flagged=True) for n in "abc"]
    info = compute_aggregate(three)
    assert info.quorum_triggered and info.score == pytest.approx(0.65)


@pytest.mark.asyncio
async def test_risk_aggregator_class_still_works_and_matches_core():
    rng = random.Random(7)
    results = rand_results(rng, _ALL_AGENTS)
    score, weights = await RiskAggregator().aggregate(results, tenant_id="parity-tenant")
    info = compute_aggregate(results, {a: 1 / 19 for a in _ALL_AGENTS}, overrides=_STATIC)
    assert score == pytest.approx(info.score)
    assert set(weights) == set(_ALL_AGENTS)


@pytest.mark.parametrize("seed", range(300))
def test_decide_llm_request_matches_original_inline_logic(seed):
    rng = random.Random(1000 + seed)
    results = rand_results(rng, rng.sample(_ALL_AGENTS, k=rng.randint(0, 19)))
    policy = rand_policy(rng)
    ml, agg = rng.choice([0.0, rng.random(), rng.random(), 1.0]), rng.random()
    breaker = CircuitBreaker()
    got = decide_llm_request(results, ml, agg, policy, breaker)
    want = oracle_chat_decision(results, ml, agg, policy, breaker)
    assert (got.decision, got.triggering_agent, got.final_score, got.shadow_override) == want


@pytest.mark.parametrize("seed", range(200))
def test_decide_by_thresholds_matches_circuit_breaker(seed):
    rng = random.Random(5000 + seed)
    results = rand_results(rng, rng.sample(_ALL_AGENTS, k=rng.randint(0, 19)), veto_p=0)
    policy = rand_policy(rng)
    score = rng.random()
    assert decide_by_thresholds(score, results, policy) == CircuitBreaker().decide(score, results, policy)

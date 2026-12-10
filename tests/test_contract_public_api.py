"""
Backward-compatibility contract. Everything listed here existed in SENTINEL 4.0.x and must keep
working: removing or renaming any of it is a breaking change. Additions are always allowed.
(Captured from the pristine 4.0.1 source.)
"""
import inspect

import pytest

import sentinel
from sentinel import models
from sentinel.agents import build_agent_mesh
from sentinel.sdk.client import SentinelClient

PUBLIC_EXPORTS = {"SentinelBlockedError", "SentinelClient", "SentinelProRequiredError", "__version__", "wrap"}

CLIENT_METHODS = {"analytics", "audit_log", "chat_intercept", "close", "compliance_export",
                  "configure_agents", "health", "screen", "trust_score", "wrap"}
CLIENT_INIT = "(self, gateway_url: 'str' = 'http://localhost:8000', api_key: 'str' = '', tenant_id: 'str' = '', timeout: 'float' = 10.0)"

MODEL_FIELDS = {
    "SentinelRequest": {"context", "max_tokens", "messages", "metadata", "model", "request_id",
                        "session_id", "temperature", "tenant_id", "timestamp"},
    "SentinelResponse": {"agent_results", "aggregate_score", "audit_id", "compliance_tags", "decision",
                         "explanation", "latency_ms", "llm_response", "request_id", "sanitized_messages"},
    "AgentResult": {"agent_name", "flagged", "latency_ms", "metadata", "score", "veto"},
    "TenantPolicy": {"allow_rewrite", "brand_guard_threshold", "compliance_region", "dpdp_enabled",
                     "hallucination_threshold", "injection_threshold", "jailbreak_threshold",
                     "lower_threshold", "multilingual_threshold", "pii_action", "pii_threshold",
                     "pricing_tier", "rbi_framework_enabled", "response_safety_threshold", "shadow_mode",
                     "tenant_id", "token_anomaly_threshold", "tool_call_threshold", "toxicity_threshold",
                     "updated_at", "upper_threshold", "use_case"},
    "AuditEvent": {"agent_scores", "aggregate_score", "audit_id", "compliance_tags", "decision",
                   "explanation", "latency_ms", "prompt_hash", "request_id", "rewritten", "signature",
                   "tenant_id", "timestamp", "triggering_agent"},
    "ChatRequest": {"context", "max_tokens", "messages", "metadata", "model", "temperature", "tenant_id"},
    "Message": {"content", "role"},
}


def test_public_exports_unchanged():
    assert PUBLIC_EXPORTS <= set(sentinel.__all__)
    for name in PUBLIC_EXPORTS:
        assert hasattr(sentinel, name)


def test_sdk_client_surface_unchanged():
    methods = {n for n, _ in inspect.getmembers(SentinelClient, inspect.isfunction) if not n.startswith("_")}
    assert CLIENT_METHODS <= methods
    assert str(inspect.signature(SentinelClient.__init__)) == CLIENT_INIT


@pytest.mark.parametrize("cls", sorted(MODEL_FIELDS))
def test_model_fields_only_grow(cls):
    assert MODEL_FIELDS[cls] <= set(getattr(models, cls).model_fields)


def test_decision_enum_values_and_order_unchanged():
    assert [d.value for d in models.Decision][:3] == ["ALLOW", "REWRITE", "BLOCK"]


def test_new_tenant_policy_fields_are_optional():
    models.TenantPolicy(tenant_id="only-required-field")        # must construct with just tenant_id


def test_build_agent_mesh_signature_and_size():
    assert str(inspect.signature(build_agent_mesh)) == "(faiss_manager=None) -> 'list[SentinelAgent]'"
    assert len(build_agent_mesh(None)) == 19


def test_legacy_import_paths_still_resolve():
    import importlib
    from sentinel.consensus import BayesianConsensus, RiskAggregator
    assert BayesianConsensus is RiskAggregator
    assert hasattr(importlib.import_module("sentinel.consensus.circuit_breaker"), "CircuitBreaker")
    redis_mod = importlib.import_module("sentinel.storage.redis_client")
    assert callable(redis_mod.get_agent_weights) and callable(redis_mod.update_agent_weight)


def test_base_install_core_is_import_light():
    """`import sentinel.core` must not drag in server/ML dependencies (base SDK = httpx + pydantic)."""
    import subprocess, sys
    code = ("import sys, sentinel.core, sentinel.detectors.reference, sentinel.cli;"
            "bad=[m for m in ('fastapi','sqlalchemy','redis','torch','transformers','yaml','aiosqlite') if m in sys.modules];"
            "print(bad)")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout.strip()
    assert out == "[]", f"core pulled in heavy modules: {out}"

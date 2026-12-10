"""
SENTINEL Core — platform foundation (v4.1)
==========================================
Domain-agnostic detection engine shared by the AI guardrail gateway, the web
protection layer, the endpoint agent and the network sensor.

Import-light on purpose: only pydantic and the standard library.
"""
from sentinel.core.actions import (
    Action, ActionExecutor, ActionRequest, ActionResult, ActionStatus, DryRunExecutor,
    DECISION_TO_ACTION,
)
from sentinel.core.aggregation import AggregateInfo, compute_aggregate
from sentinel.core.bus import EventBus
from sentinel.core.decision import LLMDecision, decide_by_thresholds, decide_llm_request
from sentinel.core.detectors import (
    Detector, DetectorRegistry, LegacyAgentAdapter, run_agents, run_detectors,
)
from sentinel.core.engine import SecurityEngine
from sentinel.core.events import EventKind, EventSource, SecurityEvent, Severity
from sentinel.core.pipeline import DetectionPipeline
from sentinel.core.policy import LocalPolicy, PolicyEngine, PolicyRule, load_policy
from sentinel.core.response import ResponseEngine
from sentinel.core.store import ChainReport, LocalEventStore
from sentinel.core.verdict import Verdict

__all__ = [
    "Action", "ActionExecutor", "ActionRequest", "ActionResult", "ActionStatus", "DryRunExecutor",
    "DECISION_TO_ACTION", "AggregateInfo", "compute_aggregate", "EventBus", "LLMDecision",
    "decide_by_thresholds", "decide_llm_request", "Detector", "DetectorRegistry",
    "LegacyAgentAdapter", "run_agents", "run_detectors", "SecurityEngine", "EventKind",
    "EventSource", "SecurityEvent", "Severity", "DetectionPipeline", "LocalPolicy",
    "PolicyEngine", "PolicyRule", "load_policy", "ResponseEngine", "ChainReport",
    "LocalEventStore", "Verdict",
]

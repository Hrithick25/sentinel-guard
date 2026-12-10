"""
SENTINEL Core — Local policy & response rules
==============================================
``LocalPolicy`` is the single-machine counterpart of ``TenantPolicy``: decision
thresholds (optionally per event kind), shadow mode, and declarative response
rules ("when X is detected, do Y"). Load it from YAML or JSON.

Example (YAML)::

    shadow_mode: false
    upper_threshold: 0.70
    per_kind:
      file: {upper_threshold: 0.60}
    fail_closed_kinds: [file]
    rules:
      - name: quarantine-malware
        match: {kinds: [file], decisions: [BLOCK]}
        then:
          - {action: quarantine_file, target_from: payload.path}
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel, Field, field_validator, model_validator

from sentinel.core.actions import DISRUPTIVE_ACTIONS, Action, ActionRequest
from sentinel.core.events import EventKind, EventSource, Severity
from sentinel.core.verdict import Verdict
from sentinel.models import Decision, TenantPolicy


class KindThresholds(BaseModel):
    lower_threshold: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    upper_threshold: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    allow_rewrite: Optional[bool] = None


class RuleMatch(BaseModel):
    kinds: List[EventKind] = Field(default_factory=list)
    sources: List[EventSource] = Field(default_factory=list)
    decisions: List[Decision] = Field(default_factory=list)
    detectors: List[str] = Field(default_factory=list)     # any of these flagged
    tags_any: List[str] = Field(default_factory=list)
    min_severity: Severity = Severity.INFO
    min_score: float = Field(default=0.0, ge=0.0, le=1.0)

    @field_validator("min_severity", mode="before")
    @classmethod
    def _severity_name(cls, v: Any) -> Any:
        if isinstance(v, str):
            try:
                return Severity[v.strip().upper()]
            except KeyError as exc:
                raise ValueError(f"unknown severity '{v}'") from exc
        return v

    def matches(self, verdict: Verdict) -> bool:
        ev = verdict.event
        if self.kinds and ev.kind not in self.kinds:
            return False
        if self.sources and ev.source not in self.sources:
            return False
        # Match on the *intended* decision so shadow mode still shows what would have fired.
        if self.decisions and verdict.intended_decision not in self.decisions:
            return False
        if verdict.severity < self.min_severity or verdict.score < self.min_score:
            return False
        if self.detectors and not set(self.detectors) & set(verdict.flagged):
            return False
        if self.tags_any and not set(self.tags_any) & set(ev.tags):
            return False
        return True


class RuleAction(BaseModel):
    action: Action
    target_from: Optional[str] = None       # e.g. payload.path, entities.src_ip, entities.pid
    requires_approval: bool = False
    params: Dict[str, Any] = Field(default_factory=dict)


class PolicyRule(BaseModel):
    name: str
    enabled: bool = True
    match: RuleMatch = Field(default_factory=RuleMatch)
    then: List[RuleAction] = Field(default_factory=list)


def default_rules() -> List[PolicyRule]:
    """Conservative defaults: alert broadly, remediate reversibly, gate disruptive actions."""
    return [
        PolicyRule(name="alert-medium-and-above",
                   match=RuleMatch(min_severity=Severity.MEDIUM),
                   then=[RuleAction(action=Action.ALERT)]),
        PolicyRule(name="quarantine-malicious-files",
                   match=RuleMatch(kinds=[EventKind.FILE], decisions=[Decision.BLOCK]),
                   then=[RuleAction(action=Action.QUARANTINE_FILE, target_from="payload.path")]),
        PolicyRule(name="kill-malicious-process",
                   match=RuleMatch(kinds=[EventKind.PROCESS], decisions=[Decision.BLOCK]),
                   then=[RuleAction(action=Action.KILL_PROCESS, target_from="entities.pid")]),
        PolicyRule(name="block-hostile-source-ip",
                   match=RuleMatch(kinds=[EventKind.NETWORK_FLOW, EventKind.HTTP_REQUEST, EventKind.DNS_QUERY],
                                   min_severity=Severity.CRITICAL),
                   then=[RuleAction(action=Action.BLOCK_IP, target_from="entities.src_ip")]),
    ]


class LocalPolicy(BaseModel):
    tenant_id: str = "local"
    shadow_mode: bool = False
    lower_threshold: float = Field(default=0.35, ge=0.0, le=1.0)
    upper_threshold: float = Field(default=0.70, ge=0.0, le=1.0)
    allow_rewrite: bool = True
    per_kind: Dict[EventKind, KindThresholds] = Field(default_factory=dict)
    # If EVERY applicable detector times out/crashes for these kinds, block instead of allowing
    # (otherwise an attacker can evade by forcing detector failures).
    fail_closed_kinds: List[EventKind] = Field(default_factory=list)
    require_approval_for_disruptive: bool = True
    rules: List[PolicyRule] = Field(default_factory=default_rules)

    @model_validator(mode="after")
    def _check(self) -> "LocalPolicy":
        if self.lower_threshold > self.upper_threshold:
            raise ValueError("lower_threshold must be <= upper_threshold")
        for kind, t in self.per_kind.items():
            lo = t.lower_threshold if t.lower_threshold is not None else self.lower_threshold
            hi = t.upper_threshold if t.upper_threshold is not None else self.upper_threshold
            if lo > hi:
                raise ValueError(f"per_kind[{kind.value}]: lower_threshold must be <= upper_threshold")
        return self

    def tenant_policy(self, kind: Optional[EventKind] = None) -> TenantPolicy:
        """Adapter so the existing CircuitBreaker/decision code can consume this policy."""
        t = self.per_kind.get(kind) if kind else None
        return TenantPolicy(
            tenant_id=self.tenant_id,
            lower_threshold=t.lower_threshold if t and t.lower_threshold is not None else self.lower_threshold,
            upper_threshold=t.upper_threshold if t and t.upper_threshold is not None else self.upper_threshold,
            allow_rewrite=t.allow_rewrite if t and t.allow_rewrite is not None else self.allow_rewrite,
            shadow_mode=self.shadow_mode,
        )


class PolicyEngine:
    """Turns a Verdict into the list of response actions the policy asks for."""

    def __init__(self, policy: LocalPolicy):
        self.policy = policy

    def plan(self, verdict: Verdict) -> List[ActionRequest]:
        seen: set = set()
        out: List[ActionRequest] = []
        for rule in self.policy.rules:
            if not rule.enabled or not rule.match.matches(verdict):
                continue
            for ra in rule.then:
                target = verdict.event.lookup(ra.target_from) if ra.target_from else None
                target = None if target in (None, "") else str(target)
                key: Tuple[Action, Optional[str]] = (ra.action, target)
                if key in seen:
                    continue
                seen.add(key)
                needs_approval = ra.requires_approval or (
                    self.policy.require_approval_for_disruptive and ra.action in DISRUPTIVE_ACTIONS
                )
                out.append(ActionRequest(
                    action=ra.action, target=target,
                    reason=f"rule '{rule.name}': {verdict.explanation.splitlines()[0] if verdict.explanation else ''}".strip(),
                    event_id=verdict.event.event_id, severity=verdict.severity,
                    params=dict(ra.params), requires_approval=needs_approval,
                ))
        return out


def load_policy(path: "str | Path") -> LocalPolicy:
    """Load a LocalPolicy from a .yaml/.yml/.json file."""
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if p.suffix.lower() in {".yaml", ".yml"}:
        try:
            import yaml  # optional dependency: pip install pyyaml
        except ImportError as exc:  # pragma: no cover
            raise RuntimeError("YAML policies need PyYAML (pip install pyyaml) — or use a .json policy") from exc
        data = yaml.safe_load(text) or {}
    else:
        data = json.loads(text)
    return LocalPolicy.model_validate(data)

"""
SENTINEL Core — Security events
================================
A single, source-agnostic envelope for everything SENTINEL can inspect:
LLM prompts (the original product), HTTP/API traffic (web protection),
files and processes (endpoint protection) and network flows (network sensor).

``SentinelRequest`` (sentinel.models) is untouched and remains the contract for
the LLM guardrail pipeline; ``SecurityEvent`` wraps it via ``from_sentinel_request``
so the existing 19-agent mesh can run inside the generic detection engine.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum, IntEnum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from sentinel.models import Message, SentinelRequest


class EventKind(str, Enum):
    # AI guardrail (existing product)
    LLM_PROMPT = "llm_prompt"
    LLM_RESPONSE = "llm_response"
    # Web / API protection
    HTTP_REQUEST = "http_request"
    API_CALL = "api_call"
    # Local (endpoint) protection
    FILE = "file"
    PROCESS = "process"
    AUTH = "auth"
    # Network protection
    NETWORK_FLOW = "network_flow"
    DNS_QUERY = "dns_query"
    # Internal
    SYSTEM = "system"


class EventSource(str, Enum):
    """Which of the protection scopes produced the event."""
    LLM = "llm"          # AI guardrail traffic
    WEB = "web"          # sites, APIs and servers instrumented with / protected by SENTINEL
    LOCAL = "local"      # the machine running the endpoint agent
    NETWORK = "network"  # traffic seen by a sensor or gateway
    SYSTEM = "system"


KIND_SOURCE: Dict[EventKind, EventSource] = {
    EventKind.LLM_PROMPT: EventSource.LLM,
    EventKind.LLM_RESPONSE: EventSource.LLM,
    EventKind.HTTP_REQUEST: EventSource.WEB,
    EventKind.API_CALL: EventSource.WEB,
    EventKind.FILE: EventSource.LOCAL,
    EventKind.PROCESS: EventSource.LOCAL,
    EventKind.AUTH: EventSource.LOCAL,
    EventKind.NETWORK_FLOW: EventSource.NETWORK,
    EventKind.DNS_QUERY: EventSource.NETWORK,
    EventKind.SYSTEM: EventSource.SYSTEM,
}

LLM_KINDS = frozenset({EventKind.LLM_PROMPT, EventKind.LLM_RESPONSE})


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def from_score(cls, score: float, *, veto: bool = False) -> "Severity":
        if veto:
            return cls.CRITICAL
        if score >= 0.85:
            return cls.CRITICAL
        if score >= 0.70:
            return cls.HIGH
        if score >= 0.35:
            return cls.MEDIUM
        if score >= 0.15:
            return cls.LOW
        return cls.INFO


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class SecurityEvent(BaseModel):
    """Generic event envelope consumed by detectors."""

    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    kind: EventKind
    source: Optional[EventSource] = None
    tenant_id: str = "local"
    timestamp: datetime = Field(default_factory=_utcnow)
    host: Optional[str] = None
    # Kind-specific content, e.g. {"path": ..., "sha256": ...} for FILE,
    # {"method": ..., "url": ..., "headers": ..., "body": ...} for HTTP_REQUEST.
    payload: Dict[str, Any] = Field(default_factory=dict)
    # Normalised indicators other components can pivot on: ip, domain, sha256, user, pid ...
    entities: Dict[str, Any] = Field(default_factory=dict)
    tags: List[str] = Field(default_factory=list)

    def model_post_init(self, __context: Any) -> None:  # noqa: D401
        if self.source is None:
            self.source = KIND_SOURCE.get(self.kind, EventSource.SYSTEM)

    # ── LLM interop ───────────────────────────────────────────────────────────
    @classmethod
    def from_sentinel_request(
        cls, req: SentinelRequest, kind: EventKind = EventKind.LLM_PROMPT
    ) -> "SecurityEvent":
        ts = req.timestamp
        if ts.tzinfo is None:           # SentinelRequest uses naive UTC
            ts = ts.replace(tzinfo=timezone.utc)
        return cls(
            event_id=req.request_id,
            kind=kind,
            tenant_id=req.tenant_id,
            timestamp=ts,
            payload={
                "messages": [m.model_dump() for m in req.messages],
                "context": req.context,
                "model": req.model,
                "temperature": req.temperature,
                "max_tokens": req.max_tokens,
                "metadata": dict(req.metadata or {}),
                "session_id": req.session_id,
            },
        )

    def to_sentinel_request(self) -> SentinelRequest:
        if self.kind not in LLM_KINDS:
            raise ValueError(f"{self.kind.value} events cannot be converted to a SentinelRequest")
        p = self.payload
        ts = self.timestamp
        if ts.tzinfo is not None:
            ts = ts.astimezone(timezone.utc).replace(tzinfo=None)
        return SentinelRequest(
            request_id=self.event_id,
            tenant_id=self.tenant_id,
            messages=[Message(**m) for m in p.get("messages", [])],
            context=p.get("context"),
            model=p.get("model", "gpt-4o"),
            temperature=p.get("temperature", 0.7),
            max_tokens=p.get("max_tokens", 1024),
            metadata=dict(p.get("metadata") or {}),
            timestamp=ts,
            session_id=p.get("session_id"),
        )

    # ── helpers ───────────────────────────────────────────────────────────────
    def lookup(self, dotted: str) -> Any:
        """Resolve ``payload.path`` / ``entities.ip`` style references. Returns None if absent."""
        head, _, rest = dotted.partition(".")
        node: Any = {"payload": self.payload, "entities": self.entities,
                     "host": self.host, "tenant_id": self.tenant_id,
                     "kind": self.kind.value, "event_id": self.event_id}.get(head)
        for part in filter(None, rest.split(".")):
            if isinstance(node, dict):
                node = node.get(part)
            else:
                return None
        return node

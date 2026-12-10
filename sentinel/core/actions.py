"""
SENTINEL Core — Response actions
=================================
Vocabulary and executor interface for automated incident response.

``Decision`` (ALLOW/REWRITE/BLOCK) is unchanged and still drives the LLM
gateway. ``Action`` is the richer vocabulary the endpoint/network/web response
engine uses; ``DECISION_TO_ACTION`` links the two.
"""
from __future__ import annotations

import uuid
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, FrozenSet, Optional

from pydantic import BaseModel, Field

from sentinel.core.events import Severity
from sentinel.models import Decision


class Action(str, Enum):
    ALLOW = "allow"
    ALERT = "alert"                  # notify only
    SANITIZE = "sanitize"            # LLM REWRITE
    BLOCK = "block"                  # reject the request / connection / operation
    QUARANTINE_FILE = "quarantine_file"   # move to the vault (reversible)
    KILL_PROCESS = "kill_process"
    BLOCK_IP = "block_ip"            # firewall rule
    ISOLATE_HOST = "isolate_host"    # cut network access except the management channel


DECISION_TO_ACTION: Dict[Decision, Action] = {
    Decision.ALLOW: Action.ALLOW,
    Decision.REWRITE: Action.SANITIZE,
    Decision.BLOCK: Action.BLOCK,
}

# Actions that change the machine/network and can hurt if wrong.
DISRUPTIVE_ACTIONS: FrozenSet[Action] = frozenset({
    Action.KILL_PROCESS, Action.BLOCK_IP, Action.ISOLATE_HOST,
})


class ActionStatus(str, Enum):
    EXECUTED = "executed"
    DRY_RUN = "dry_run"                    # executor simulated it
    SHADOW = "shadow"                      # shadow mode: recorded, never executed
    PENDING_APPROVAL = "pending_approval"
    REJECTED = "rejected"
    SKIPPED = "skipped"                    # no executor / no target
    FAILED = "failed"


def _now() -> datetime:
    return datetime.now(timezone.utc)


class ActionRequest(BaseModel):
    request_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    action: Action
    target: Optional[str] = None
    reason: str = ""
    event_id: str = ""
    severity: Severity = Severity.INFO
    params: Dict[str, Any] = Field(default_factory=dict)
    requires_approval: bool = False
    created_at: datetime = Field(default_factory=_now)


class ActionResult(BaseModel):
    request: ActionRequest
    status: ActionStatus
    detail: str = ""
    completed_at: datetime = Field(default_factory=_now)


class ActionExecutor(ABC):
    """Performs one or more kinds of action. Raise on failure; return a short detail on success."""

    actions: FrozenSet[Action] = frozenset()

    def supports(self, action: Action) -> bool:
        return action in self.actions

    @abstractmethod
    async def execute(self, request: ActionRequest) -> str:
        ...


class DryRunExecutor(ActionExecutor):
    """Records what *would* happen. Supports every action; changes nothing."""

    actions = frozenset(Action)

    def __init__(self) -> None:
        self.log: list = []

    async def execute(self, request: ActionRequest) -> str:
        self.log.append((request.action, request.target))
        return f"would {request.action.value} {request.target or ''}".strip()

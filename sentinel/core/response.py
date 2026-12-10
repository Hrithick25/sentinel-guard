"""
SENTINEL Core — Response engine
================================
Executes the actions a policy asks for, with the safety rails an automated
responder needs:

* **dry-run by default** — nothing touches the machine until you opt in;
* **shadow mode** — actions are recorded, never executed;
* **approval gate** — disruptive actions (kill process, block IP, isolate host)
  wait for ``approve()`` unless the policy turns that off;
* **no executor / no target → SKIPPED**, never a crash.
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any, Dict, Iterable, List

from sentinel.core.actions import (
    Action, ActionExecutor, ActionRequest, ActionResult, ActionStatus, DryRunExecutor,
)
from sentinel.core.policy import LocalPolicy, PolicyEngine
from sentinel.core.verdict import Verdict

logger = logging.getLogger("sentinel.core.response")

_NEEDS_TARGET = {Action.QUARANTINE_FILE, Action.KILL_PROCESS, Action.BLOCK_IP}
_NO_EXECUTION = {Action.ALLOW, Action.SANITIZE, Action.BLOCK, Action.ALERT}   # handled inline / by notifiers


class ResponseEngine:
    def __init__(
        self,
        policy: LocalPolicy,
        *,
        executors: Iterable[ActionExecutor] = (),
        dry_run: bool = True,
        bus: Any = None,
        store: Any = None,
    ):
        self.policy = policy
        self.planner = PolicyEngine(policy)
        self.executors: List[ActionExecutor] = list(executors)
        self.dry_run = dry_run
        self._dry = DryRunExecutor()
        self._bus = bus
        self._store = store
        self._pending: Dict[str, ActionRequest] = {}

    # ── public API ────────────────────────────────────────────────────────────
    async def handle(self, verdict: Verdict) -> List[ActionResult]:
        results: List[ActionResult] = []
        for req in self.planner.plan(verdict):
            if self.policy.shadow_mode:
                res = ActionResult(request=req, status=ActionStatus.SHADOW,
                                   detail=f"shadow mode: would {req.action.value} {req.target or ''}".strip())
            elif req.requires_approval:
                self._pending[req.request_id] = req
                res = ActionResult(request=req, status=ActionStatus.PENDING_APPROVAL,
                                   detail="waiting for approval")
            else:
                res = await self._dispatch(req)
            await self._emit(res)
            results.append(res)
        return results

    def pending(self) -> List[ActionRequest]:
        return list(self._pending.values())

    async def approve(self, request_id: str, approver: str = "") -> ActionResult:
        req = self._pending.pop(request_id, None)
        if req is None:
            raise KeyError(f"no pending action '{request_id}'")
        res = await self._dispatch(req)
        if approver:
            res.detail = f"approved by {approver}: {res.detail}"
        await self._emit(res)
        return res

    async def reject(self, request_id: str, reason: str = "") -> ActionResult:
        req = self._pending.pop(request_id, None)
        if req is None:
            raise KeyError(f"no pending action '{request_id}'")
        res = ActionResult(request=req, status=ActionStatus.REJECTED, detail=reason or "rejected")
        await self._emit(res)
        return res

    # ── internals ─────────────────────────────────────────────────────────────
    async def _dispatch(self, req: ActionRequest) -> ActionResult:
        if req.action in _NEEDS_TARGET and not req.target:
            return ActionResult(request=req, status=ActionStatus.SKIPPED, detail="no target resolved from event")
        if req.action in _NO_EXECUTION and not any(e.supports(req.action) for e in self.executors):
            # Inline decisions and alerts need no host-side executor.
            return ActionResult(request=req, status=ActionStatus.EXECUTED if not self.dry_run else ActionStatus.DRY_RUN,
                                detail=f"{req.action.value} recorded")
        if self.dry_run:
            detail = await self._dry.execute(req)
            return ActionResult(request=req, status=ActionStatus.DRY_RUN, detail=detail)
        executor = next((e for e in self.executors if e.supports(req.action)), None)
        if executor is None:
            return ActionResult(request=req, status=ActionStatus.SKIPPED,
                                detail=f"no executor registered for {req.action.value}")
        try:
            detail = await executor.execute(req)
            return ActionResult(request=req, status=ActionStatus.EXECUTED, detail=detail or "")
        except Exception as exc:  # noqa: BLE001
            logger.error("Action %s on %s failed: %s", req.action.value, req.target, exc)
            return ActionResult(request=req, status=ActionStatus.FAILED, detail=str(exc))

    async def _emit(self, res: ActionResult) -> None:
        if self._store is not None:
            try:
                await asyncio.to_thread(self._store.record_action, res)
            except Exception as exc:  # noqa: BLE001
                logger.error("Could not persist action result: %s", exc)
        if self._bus is not None:
            self._bus.publish_nowait("action", res)

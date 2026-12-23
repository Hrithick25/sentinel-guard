"""Release exactly the approved document through a trusted, single-recipient adapter.

Only the proposal comes from the model. All other inputs, including the database
and verified records, must be owned by the trusted application.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .inspection import Session


class Blocked(Exception):
    """A precondition failed before this invocation reached the adapter."""

    def __init__(self, code: str, rules: tuple[str, ...] = ()) -> None:
        self.code = code
        self.rules = rules
        super().__init__(code)


class UncertainDelivery(RuntimeError):
    """The adapter may have run. Check the provider and reconcile, never auto-retry."""


def _id(value: str) -> None:
    if type(value) is not str or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value):
        raise ValueError("expected an opaque identifier")


def _hash(*fields: str) -> str:
    return hashlib.sha256(json.dumps(fields, separators=(",", ":")).encode()).hexdigest()


@dataclass(frozen=True, slots=True)
class Scope:
    workspace: str
    client: str
    job: str

    def __post_init__(self) -> None:
        for value in (self.workspace, self.client, self.job):
            _id(value)

    @property
    def key(self) -> str:
        # A changed client, recipient, document or agent run cannot reset the job.
        return _hash("sentinel.release.v1", self.workspace, self.job)


@dataclass(frozen=True, slots=True)
class Recipient:
    scope: Scope
    address: str = field(repr=False)

    def __post_init__(self) -> None:
        # Deliberately narrow mailbox subset. The host verifies ownership.
        domain = r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
        if (type(self.address) is not str or len(self.address) > 254
                or not re.fullmatch(rf"[a-zA-Z0-9_+%-]+(?:\.[a-zA-Z0-9_+%-]+)*@{domain}(?:\.{domain})+", self.address)
                or len(self.address.split("@")[0]) > 64):
            raise ValueError("expected a single plain email address")


@dataclass(frozen=True, slots=True)
class Document:
    scope: Scope
    ref: str
    content: bytes = field(repr=False)

    def __post_init__(self) -> None:
        _id(self.ref)
        if type(self.content) is not bytes or not self.content:
            raise ValueError("expected immutable, non-empty document bytes")


@dataclass(frozen=True, slots=True)
class Approval:
    scope: Scope
    document: str
    fingerprint: str
    expires_at: int


def authorize(scope: Scope, recipient: Recipient, document: Document, *, expires_at: int) -> Approval:
    """Host only. Snapshot a verified decision, with expiry in Unix seconds."""
    if type(expires_at) is not int or expires_at <= time.time():
        raise Blocked("expired")
    if recipient.scope != scope:
        raise Blocked("recipient_scope")
    if document.scope != scope:
        raise Blocked("document_scope")
    fingerprint = _hash("sentinel.document.v1", scope.workspace, scope.client, scope.job,
                        recipient.address, document.ref, hashlib.sha256(document.content).hexdigest(),
                        str(expires_at))
    return Approval(scope, document.ref, fingerprint, expires_at)


@dataclass(frozen=True, slots=True)
class Delivery:
    key: str
    recipient: str = field(repr=False)
    content: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class Receipt:
    key: str
    fingerprint: str
    status: str
    updated_at: int


Resolve = Callable[[Scope], tuple[Recipient, Document]]
Deliver = Callable[[Delivery], bool]


class Outbox:
    """Durable one-attempt journal shared by workers on the same local filesystem."""

    def __init__(self, path: str | Path) -> None:
        if not str(path) or str(path) == ":memory:":
            raise ValueError("a persistent database path is required")
        self._path = Path(path).resolve()
        with closing(sqlite3.connect(self._path)) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS releases (
                job_key TEXT PRIMARY KEY,
                fingerprint TEXT NOT NULL,
                status TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            )""")

    def _connect(self) -> sqlite3.Connection:
        # Do not recreate a missing database in the middle of a run.
        return sqlite3.connect(self._path.as_uri() + "?mode=rw", uri=True)

    def receipt(self, approval: Approval) -> Receipt | None:
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT job_key, fingerprint, status, updated_at FROM releases WHERE job_key=?",
                (approval.scope.key,),
            ).fetchone()
        if row and row[1] != approval.fingerprint:
            raise Blocked("job_conflict")
        return Receipt(*row) if row else None

    def _reserve(self, approval: Approval) -> None:
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if time.time() >= approval.expires_at:
                raise Blocked("expired")
            row = db.execute("SELECT fingerprint FROM releases WHERE job_key=?",
                             (approval.scope.key,)).fetchone()
            if row:
                raise Blocked("already_attempted" if row[0] == approval.fingerprint else "job_conflict")
            db.execute("INSERT INTO releases VALUES (?, ?, 'started', ?)",
                       (approval.scope.key, approval.fingerprint, int(time.time())))
        # Commit before handing out bytes. A crash here requires reconciliation.

    def _finish(self, approval: Approval, status: str, *, reconcile: bool = False) -> Receipt:
        receipt = Receipt(approval.scope.key, approval.fingerprint, status, int(time.time()))
        with closing(self._connect()) as db, db:
            result = db.execute(
                """UPDATE releases SET status=?, updated_at=?
                   WHERE job_key=? AND fingerprint=? AND (status='started' OR (status='unknown' AND ?))""",
                (status, receipt.updated_at, receipt.key, receipt.fingerprint, reconcile),
            )
            if result.rowcount != 1:
                raise Blocked("state_conflict")
        return receipt

    def reconcile(self, approval: Approval, *, accepted: bool) -> Receipt:
        """Host only, after the worker stopped and an independent provider check.
        Neither resolution permits a second attempt for this job.
        """
        if type(accepted) is not bool:
            raise ValueError("expected explicit provider confirmation")
        return self._finish(approval, "confirmed" if accepted else "closed", reconcile=True)

    def dispatch(self, approval: Approval, proposal: dict, *, resolve: Resolve,
                 session: Session, deliver: Deliver) -> Receipt:
        """Only proposal is model-controlled. A synchronous adapter must return True
        after acceptance. Never pass additional model parameters to that adapter.
        """
        if (type(proposal) is not dict or proposal.keys() != {"document"}
                or type(proposal["document"]) is not str):
            raise Blocked("unexpected_fields")
        if proposal["document"] != approval.document:
            raise Blocked("wrong_document")
        if time.time() >= approval.expires_at:
            raise Blocked("expired")
        recipient, document = resolve(approval.scope)
        current = authorize(approval.scope, recipient, document, expires_at=approval.expires_at)
        if current != approval:
            raise Blocked("approval_changed")
        # The mandatory scope check above cannot be overridden by a detector.
        # Rust inspects the outbound metadata. The opaque document is never parsed.
        verdict = session.check_call("send_email", {"to": recipient.address, "document": document.ref},
                                     server="sentinel-release")
        if not verdict.allowed:
            raise Blocked("guard_" + verdict.decision, verdict.rules)
        delivery = Delivery(approval.scope.key, recipient.address, document.content)
        self._reserve(approval)
        try:
            if deliver(delivery) is not True:
                raise UncertainDelivery(delivery.key)
        except Exception:
            try:
                self._finish(approval, "unknown")
            except (sqlite3.Error, Blocked):
                pass  # The committed 'started' row still prevents automatic replay.
            raise UncertainDelivery(delivery.key) from None
        try:
            return self._finish(approval, "accepted")
        except (sqlite3.Error, Blocked):
            raise UncertainDelivery(delivery.key) from None

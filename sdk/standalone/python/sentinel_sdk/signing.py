"""Approvals that can cross a process boundary, such as reviewer app to release worker.

HMAC with one shared key: anyone holding the key can also issue approvals. Give it to the
reviewer application and the worker only, never to the agent's process.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time

from .release import Approval, Blocked, Scope

_PREFIX = "sr1"


def _mac(key: bytes, body: str) -> str:
    if type(key) is not bytes or len(key) < 32:
        raise ValueError("expected a key of at least 32 random bytes")
    return hmac.new(key, f"{_PREFIX}.{body}".encode(), hashlib.sha256).hexdigest()


def sign(approval: Approval, *, actor: str, key: bytes) -> str:
    """actor is the signed-in reviewer, taken from your identity system."""
    if type(actor) is not str or not 1 <= len(actor) <= 256:
        raise ValueError("expected the reviewer's identity")
    data = {
        "workspace": approval.scope.workspace, "client": approval.scope.client,
        "job": approval.scope.job, "document": approval.document,
        "fingerprint": approval.fingerprint, "expires_at": approval.expires_at,
        "reviewed": list(approval.reviewed), "actor": actor,
    }
    body = base64.urlsafe_b64encode(json.dumps(data, separators=(",", ":")).encode()).decode()
    return f"{_PREFIX}.{body}.{_mac(key, body)}"


def verify(token: str, *, key: bytes) -> tuple[Approval, str]:
    """The approval and who gave it. dispatch still rechecks the current records."""
    parts = token.split(".") if type(token) is str and token.isascii() else []
    if len(parts) != 3 or parts[0] != _PREFIX or not hmac.compare_digest(_mac(key, parts[1]), parts[2]):
        raise Blocked("bad_signature")
    data = json.loads(base64.urlsafe_b64decode(parts[1]))
    if data["expires_at"] <= time.time():
        raise Blocked("expired")
    scope = Scope(data["workspace"], data["client"], data["job"])
    return Approval(scope, data["document"], data["fingerprint"], data["expires_at"],
                    tuple(data["reviewed"])), data["actor"]

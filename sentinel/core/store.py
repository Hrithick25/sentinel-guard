"""
SENTINEL Core — Local event store (SQLite, tamper-evident)
===========================================================
Zero-dependency persistence for the standalone service (stdlib ``sqlite3``;
no Postgres/Redis needed). Every verdict is appended to a hash chain:

    hash[n] = H(prev_hash[n] || canonical_json(record[n]))

so editing or deleting a row in the middle is detected by ``verify_chain()``.
Pass ``chain_key`` to use HMAC-SHA256 instead of plain SHA-256 — then someone who
can edit the file but does not hold the key cannot recompute a valid chain.
Limitation: truncating the *tail* cannot be detected from the file alone; export
``head()`` to an external system if you need that guarantee.

Privacy: LLM prompt/response content is NOT stored by default — only its SHA-256,
matching the gateway's ``prompt_hash`` audit behaviour.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from sentinel.core.actions import ActionResult
from sentinel.core.events import LLM_KINDS, EventKind, Severity
from sentinel.core.verdict import Verdict

GENESIS = "0" * 64

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    seq          INTEGER PRIMARY KEY,
    ts           TEXT NOT NULL,
    event_id     TEXT NOT NULL,
    kind         TEXT NOT NULL,
    source       TEXT NOT NULL,
    tenant_id    TEXT NOT NULL,
    severity     INTEGER NOT NULL,
    decision     TEXT NOT NULL,
    score        REAL NOT NULL,
    trigger      TEXT,
    verdict_json TEXT NOT NULL,
    prev_hash    TEXT NOT NULL,
    hash         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_event_id ON events(event_id);
CREATE INDEX IF NOT EXISTS idx_events_kind_ts  ON events(kind, ts);
CREATE INDEX IF NOT EXISTS idx_events_sev      ON events(severity);
CREATE TABLE IF NOT EXISTS actions (
    seq      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts       TEXT NOT NULL,
    event_id TEXT NOT NULL,
    action   TEXT NOT NULL,
    target   TEXT,
    status   TEXT NOT NULL,
    detail   TEXT,
    request_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_actions_event ON actions(event_id);
"""


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


@dataclass
class ChainReport:
    ok: bool
    checked: int
    first_bad_seq: Optional[int] = None
    reason: str = ""


class LocalEventStore:
    def __init__(
        self,
        path: Union[str, Path] = ":memory:",
        *,
        chain_key: Optional[bytes] = None,
        store_llm_content: bool = False,
    ):
        self.path = str(path)
        self._key = chain_key
        self._store_llm_content = store_llm_content
        self._lock = threading.RLock()
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        # isolation_level=None → we control transactions explicitly
        self._conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            if self.path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.executescript(_SCHEMA)

    # ── hashing ───────────────────────────────────────────────────────────────
    def _digest(self, prev_hash: str, body: str) -> str:
        msg = (prev_hash + body).encode("utf-8")
        if self._key:
            return hmac.new(self._key, msg, hashlib.sha256).hexdigest()
        return hashlib.sha256(msg).hexdigest()

    # ── write ─────────────────────────────────────────────────────────────────
    def _storable(self, verdict: Verdict) -> Dict[str, Any]:
        data = verdict.model_dump(mode="json")
        if verdict.event.kind in LLM_KINDS and not self._store_llm_content:
            raw = _canonical(verdict.event.payload.get("messages", []))
            data["event"]["payload"] = {
                "redacted": True,
                "sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
            }
        return data

    def append_verdict(self, verdict: Verdict) -> int:
        data = self._storable(verdict)
        record = {
            "ts": verdict.evaluated_at.isoformat(),
            "event_id": verdict.event.event_id,
            "kind": verdict.event.kind.value,
            "source": verdict.event.source.value,
            "tenant_id": verdict.event.tenant_id,
            "severity": int(verdict.severity),
            "decision": verdict.decision.value,
            "score": round(verdict.score, 6),
            "trigger": verdict.triggering_detector,
            "verdict_json": _canonical(data),
        }
        with self._lock:
            c = self._conn
            c.execute("BEGIN IMMEDIATE")
            try:
                row = c.execute("SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
                prev_seq, prev_hash = (row["seq"], row["hash"]) if row else (0, GENESIS)
                seq = prev_seq + 1
                digest = self._digest(prev_hash, _canonical({**record, "seq": seq}))
                c.execute(
                    "INSERT INTO events (seq, ts, event_id, kind, source, tenant_id, severity, decision,"
                    " score, trigger, verdict_json, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (seq, record["ts"], record["event_id"], record["kind"], record["source"],
                     record["tenant_id"], record["severity"], record["decision"], record["score"],
                     record["trigger"], record["verdict_json"], prev_hash, digest),
                )
                c.execute("COMMIT")
                return seq
            except BaseException:
                c.execute("ROLLBACK")
                raise

    def record_action(self, result: ActionResult) -> None:
        req = result.request
        with self._lock:
            self._conn.execute(
                "INSERT INTO actions (ts, event_id, action, target, status, detail, request_json)"
                " VALUES (?,?,?,?,?,?,?)",
                (result.completed_at.isoformat(), req.event_id, req.action.value, req.target,
                 result.status.value, result.detail, _canonical(req.model_dump(mode="json"))),
            )

    # ── read ──────────────────────────────────────────────────────────────────
    def recent(
        self,
        limit: int = 100,
        *,
        kind: Optional[EventKind] = None,
        min_severity: Severity = Severity.INFO,
        decision: Optional[str] = None,
        before_seq: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        sql, args = "SELECT seq, verdict_json FROM events WHERE severity >= ?", [int(min_severity)]
        if kind:
            sql += " AND kind = ?"; args.append(kind.value)
        if decision:
            sql += " AND decision = ?"; args.append(decision)
        if before_seq:
            sql += " AND seq < ?"; args.append(before_seq)
        sql += " ORDER BY seq DESC LIMIT ?"; args.append(max(1, min(int(limit), 1000)))
        with self._lock:
            rows = self._conn.execute(sql, args).fetchall()
        return [{"seq": r["seq"], **json.loads(r["verdict_json"])} for r in rows]

    def get(self, event_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            r = self._conn.execute(
                "SELECT seq, verdict_json FROM events WHERE event_id = ? ORDER BY seq DESC LIMIT 1", (event_id,)
            ).fetchone()
        return {"seq": r["seq"], **json.loads(r["verdict_json"])} if r else None

    def actions(self, limit: int = 100, event_id: Optional[str] = None) -> List[Dict[str, Any]]:
        sql, args = "SELECT ts, event_id, action, target, status, detail FROM actions", []
        if event_id:
            sql += " WHERE event_id = ?"; args.append(event_id)
        sql += " ORDER BY seq DESC LIMIT ?"; args.append(max(1, min(int(limit), 1000)))
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, args).fetchall()]

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            c = self._conn
            total = c.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            by_decision = {r[0]: r[1] for r in c.execute("SELECT decision, COUNT(*) FROM events GROUP BY decision")}
            by_kind = {r[0]: r[1] for r in c.execute("SELECT kind, COUNT(*) FROM events GROUP BY kind")}
            by_source = {r[0]: r[1] for r in c.execute("SELECT source, COUNT(*) FROM events GROUP BY source")}
        return {"total": total, "by_decision": by_decision, "by_kind": by_kind, "by_source": by_source}

    def head(self) -> Dict[str, Any]:
        """Latest (seq, hash) — export this externally to anchor the chain."""
        with self._lock:
            r = self._conn.execute("SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        return {"seq": r["seq"], "hash": r["hash"]} if r else {"seq": 0, "hash": GENESIS}

    # ── integrity ─────────────────────────────────────────────────────────────
    def verify_chain(self) -> ChainReport:
        prev_hash, prev_seq, checked = GENESIS, 0, 0
        with self._lock:
            rows = self._conn.execute("SELECT * FROM events ORDER BY seq ASC").fetchall()
        for r in rows:
            if r["seq"] != prev_seq + 1:
                return ChainReport(False, checked, r["seq"], "sequence gap (row deleted?)")
            if r["prev_hash"] != prev_hash:
                return ChainReport(False, checked, r["seq"], "prev_hash mismatch")
            record = {k: r[k] for k in ("ts", "event_id", "kind", "source", "tenant_id", "severity",
                                        "decision", "score", "trigger", "verdict_json")}
            expect = self._digest(prev_hash, _canonical({**record, "seq": r["seq"]}))
            if not hmac.compare_digest(expect, r["hash"]):
                return ChainReport(False, checked, r["seq"], "record content or hash was modified")
            prev_hash, prev_seq, checked = r["hash"], r["seq"], checked + 1
        return ChainReport(True, checked)

    # ── async convenience ─────────────────────────────────────────────────────
    async def aappend_verdict(self, verdict: Verdict) -> int:
        return await asyncio.to_thread(self.append_verdict, verdict)

    async def arecent(self, *a: Any, **kw: Any) -> List[Dict[str, Any]]:
        return await asyncio.to_thread(self.recent, *a, **kw)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

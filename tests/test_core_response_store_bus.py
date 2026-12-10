"""Policy → response actions, tamper-evident store, event bus."""
import asyncio
import sqlite3

import pytest

from sentinel.core import (
    Action, ActionExecutor, ActionStatus, DetectionPipeline, DetectorRegistry, EventBus, EventKind,
    LocalEventStore, LocalPolicy, ResponseEngine, SecurityEngine, SecurityEvent, Severity,
)
from sentinel.core.policy import load_policy
from sentinel.models import Decision
from tests.test_core_events_pipeline import Fixed


async def verdict_for(event, score, *, policy=None, veto=False, kinds=None):
    det = Fixed("d", score, kinds=kinds or (event.kind,), veto=veto)
    return await DetectionPipeline(DetectorRegistry([det]), policy=policy).evaluate(event)


def mal_file(path="C:/tmp/bad.exe"):
    return SecurityEvent(kind=EventKind.FILE, payload={"path": path})


class Recorder(ActionExecutor):
    actions = frozenset({Action.QUARANTINE_FILE, Action.KILL_PROCESS})
    def __init__(self, fail=False): self.calls, self.fail = [], fail
    async def execute(self, request):
        if self.fail:
            raise PermissionError("access denied")
        self.calls.append((request.action, request.target))
        return "done"


# ── Response engine ───────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_default_is_dry_run_and_never_calls_executors():
    rec = Recorder()
    eng = ResponseEngine(LocalPolicy(), executors=[rec])                    # dry_run defaults to True
    res = await eng.handle(await verdict_for(mal_file(), 0.95))
    q = next(r for r in res if r.request.action == Action.QUARANTINE_FILE)
    assert q.status == ActionStatus.DRY_RUN and q.request.target == "C:/tmp/bad.exe" and rec.calls == []


@pytest.mark.asyncio
async def test_live_mode_executes_reversible_actions():
    rec = Recorder()
    res = await ResponseEngine(LocalPolicy(), executors=[rec], dry_run=False).handle(await verdict_for(mal_file(), 0.95))
    assert rec.calls == [(Action.QUARANTINE_FILE, "C:/tmp/bad.exe")]
    assert any(r.status == ActionStatus.EXECUTED for r in res)


@pytest.mark.asyncio
async def test_disruptive_actions_wait_for_approval_then_run_once():
    rec = Recorder()
    ev = SecurityEvent(kind=EventKind.PROCESS, payload={"name": "evil.exe"}, entities={"pid": 4242})
    eng = ResponseEngine(LocalPolicy(), executors=[rec], dry_run=False)
    res = await eng.handle(await verdict_for(ev, 0.95))
    kill = next(r for r in res if r.request.action == Action.KILL_PROCESS)
    assert kill.status == ActionStatus.PENDING_APPROVAL and rec.calls == []
    done = await eng.approve(kill.request.request_id, approver="alice")
    assert done.status == ActionStatus.EXECUTED and "alice" in done.detail
    assert rec.calls == [(Action.KILL_PROCESS, "4242")]
    with pytest.raises(KeyError):
        await eng.approve(kill.request.request_id)                           # cannot approve twice


@pytest.mark.asyncio
async def test_reject_discards_pending_action():
    ev = SecurityEvent(kind=EventKind.PROCESS, entities={"pid": 1})
    eng = ResponseEngine(LocalPolicy(), executors=[Recorder()], dry_run=False)
    await eng.handle(await verdict_for(ev, 0.95))
    pend = eng.pending()[0]
    out = await eng.reject(pend.request_id, "false positive")
    assert out.status == ActionStatus.REJECTED and eng.pending() == []


@pytest.mark.asyncio
async def test_shadow_mode_records_what_would_have_happened_without_acting():
    rec = Recorder()
    pol = LocalPolicy(shadow_mode=True)
    res = await ResponseEngine(pol, executors=[rec], dry_run=False).handle(await verdict_for(mal_file(), 0.95, policy=pol))
    assert res and all(r.status == ActionStatus.SHADOW for r in res) and rec.calls == []
    assert any(r.request.action == Action.QUARANTINE_FILE for r in res)       # rule matched the *intended* BLOCK


@pytest.mark.asyncio
async def test_missing_target_missing_executor_and_executor_failure_never_crash():
    no_target = await ResponseEngine(LocalPolicy(require_approval_for_disruptive=False), executors=[Recorder()],
                                     dry_run=False).handle(await verdict_for(SecurityEvent(kind=EventKind.PROCESS), 0.95))
    assert any(r.status == ActionStatus.SKIPPED and "no target" in r.detail for r in no_target)
    no_exec = await ResponseEngine(LocalPolicy(), dry_run=False).handle(await verdict_for(mal_file(), 0.95))
    assert any(r.status == ActionStatus.SKIPPED and "no executor" in r.detail for r in no_exec)
    failing = await ResponseEngine(LocalPolicy(), executors=[Recorder(fail=True)], dry_run=False).handle(await verdict_for(mal_file(), 0.95))
    assert any(r.status == ActionStatus.FAILED and "access denied" in r.detail for r in failing)


@pytest.mark.asyncio
async def test_benign_events_trigger_nothing():
    assert await ResponseEngine(LocalPolicy()).handle(await verdict_for(mal_file(), 0.0)) == []


def test_policy_validation_and_file_loading(tmp_path):
    with pytest.raises(ValueError):
        LocalPolicy(lower_threshold=0.9, upper_threshold=0.2)
    with pytest.raises(ValueError):
        LocalPolicy(per_kind={"file": {"lower_threshold": 0.9, "upper_threshold": 0.1}})
    f = tmp_path / "policy.yaml"
    f.write_text("shadow_mode: true\nupper_threshold: 0.6\nper_kind:\n  file: {upper_threshold: 0.5}\n"
                 "rules:\n  - name: r1\n    match: {kinds: [file], min_severity: high}\n"
                 "    then: [{action: alert}]\n", encoding="utf-8")
    p = load_policy(f)
    assert p.shadow_mode and p.upper_threshold == 0.6 and len(p.rules) == 1
    assert p.rules[0].match.min_severity == Severity.HIGH and p.tenant_policy(EventKind.FILE).upper_threshold == 0.5
    (tmp_path / "p.json").write_text('{"upper_threshold": 0.8}', encoding="utf-8")
    assert load_policy(tmp_path / "p.json").upper_threshold == 0.8


# ── Store ─────────────────────────────────────────────────────────────────────

async def _fill(store, n=4):
    for i in range(n):
        store.append_verdict(await verdict_for(mal_file(f"C:/f{i}.exe"), 0.9 if i % 2 else 0.1))


@pytest.mark.asyncio
async def test_store_roundtrip_queries_and_stats():
    s = LocalEventStore(":memory:")
    await _fill(s, 4)
    assert len(s.recent(10)) == 4 and s.recent(10)[0]["seq"] == 4          # newest first
    assert {r["decision"] for r in s.recent(10, decision="BLOCK")} == {"BLOCK"}
    assert all(r["severity"] >= Severity.HIGH for r in s.recent(10, min_severity=Severity.HIGH))
    ev_id = s.recent(1)[0]["event"]["event_id"]
    assert s.get(ev_id)["event"]["event_id"] == ev_id and s.get("nope") is None
    st = s.stats()
    assert st["total"] == 4 and st["by_kind"] == {"file": 4} and st["by_source"] == {"local": 4}
    assert s.verify_chain().ok and s.verify_chain().checked == 4


@pytest.mark.asyncio
async def test_store_persists_across_reopen_and_keeps_chain_continuous(tmp_path):
    path = tmp_path / "s.db"
    s = LocalEventStore(path); await _fill(s, 2); head = s.head(); s.close()
    s2 = LocalEventStore(path)
    assert s2.head() == head
    await _fill(s2, 2)
    assert s2.verify_chain().ok and s2.verify_chain().checked == 4


@pytest.mark.asyncio
async def test_tampering_is_detected(tmp_path):
    path = tmp_path / "s.db"
    s = LocalEventStore(path); await _fill(s, 5); s.close()
    raw = sqlite3.connect(path)
    raw.execute("UPDATE events SET decision='ALLOW' WHERE seq=2"); raw.commit()
    rep = LocalEventStore(path).verify_chain()
    assert not rep.ok and rep.first_bad_seq == 2

    raw.execute("UPDATE events SET decision='BLOCK' WHERE seq=2")           # undo, then delete a row
    raw.execute("DELETE FROM events WHERE seq=3"); raw.commit()
    rep = LocalEventStore(path).verify_chain()
    assert not rep.ok and rep.first_bad_seq == 4 and "gap" in rep.reason
    raw.close()


@pytest.mark.asyncio
async def test_hmac_key_prevents_recomputing_the_chain(tmp_path):
    path = tmp_path / "s.db"
    s = LocalEventStore(path, chain_key=b"secret-key"); await _fill(s, 3); s.close()
    assert LocalEventStore(path, chain_key=b"secret-key").verify_chain().ok
    assert not LocalEventStore(path, chain_key=b"wrong-key").verify_chain().ok
    assert not LocalEventStore(path).verify_chain().ok                       # plain SHA-256 can't validate an HMAC chain


@pytest.mark.asyncio
async def test_llm_prompt_content_is_not_stored_by_default():
    from sentinel.models import Message, SentinelRequest
    ev = SecurityEvent.from_sentinel_request(SentinelRequest(tenant_id="t", messages=[Message(role="user", content="my secret prompt")]))
    v = await DetectionPipeline(DetectorRegistry([Fixed("d", 0.1, kinds=(EventKind.LLM_PROMPT,))])).evaluate(ev)
    s = LocalEventStore(":memory:"); s.append_verdict(v)
    stored = s.recent(1)[0]
    assert "my secret prompt" not in str(stored) and stored["event"]["payload"]["redacted"] is True
    keep = LocalEventStore(":memory:", store_llm_content=True); keep.append_verdict(v)
    assert "my secret prompt" in str(keep.recent(1)[0])


@pytest.mark.asyncio
async def test_engine_end_to_end_persists_publishes_and_survives_broken_plumbing():
    bus, store = EventBus(), LocalEventStore(":memory:")
    seen = []
    bus.subscribe("verdict", seen.append)
    bus.subscribe("action", seen.append)
    await bus.start()
    eng = SecurityEngine(DetectorRegistry([Fixed("d", 0.95, kinds=(EventKind.FILE,))]), store=store, bus=bus)
    v = await eng.submit(mal_file())
    await bus.join(); await bus.stop()
    assert v.decision == Decision.BLOCK and store.stats()["total"] == 1
    assert any(getattr(x, "decision", None) == Decision.BLOCK for x in seen) and store.actions()

    class Broken:
        def append_verdict(self, v): raise OSError("disk full")
        def record_action(self, r): raise OSError("disk full")
    v2 = await SecurityEngine(DetectorRegistry([Fixed("d", 0.95)]), store=Broken()).submit(mal_file())
    assert v2.decision == Decision.BLOCK                                      # detection never depends on plumbing


# ── Bus ───────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_bus_delivers_filters_and_isolates_failing_subscribers():
    bus, got, ok = EventBus(), [], []
    bus.subscribe("t", lambda m: 1 / 0)                                       # always crashes
    async def slow(m): await asyncio.sleep(10)
    bus._handler_timeout = 0.05                                                # make the slow handler time out quickly
    bus.subscribe("t", slow)
    bus.subscribe("t", got.append, predicate=lambda m: m % 2 == 0)
    sid = bus.subscribe("t", ok.append)
    await bus.start()
    for i in range(4):
        bus.publish_nowait("t", i)
    await bus.join()
    bus.unsubscribe(sid); bus.publish_nowait("t", 99); await bus.join(); await bus.stop()
    assert got == [0, 2]                                   # predicate keeps evens; 99 is odd
    assert ok == [0, 1, 2, 3]                              # unsubscribed before 99
    assert bus.handler_errors == 10                        # 5 crashes + 5 timeouts, none of them fatal


@pytest.mark.asyncio
async def test_bus_drops_oldest_when_full_and_counts_it():
    bus, got = EventBus(maxsize=3), []
    bus.subscribe("t", got.append)
    for i in range(5):
        bus.publish_nowait("t", i)                                            # no consumer yet
    assert bus.dropped == 2
    await bus.start(); await bus.join(); await bus.stop()
    assert got == [2, 3, 4]

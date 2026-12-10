"""The no-Redis fallback must support every command the agents use (3 agents silently failed before)."""
import pytest

from sentinel.storage import redis_client as rc


@pytest.fixture(autouse=True)
def clean_memory():
    for d in (rc._memory_store, rc._memory_hash, rc._memory_ttl, rc._memory_list, rc._memory_zset):
        d.clear()
    yield


@pytest.mark.asyncio
async def test_list_commands_match_redis_semantics():
    r = rc._MemoryRedis()
    assert await r.rpush("k", "a", "b", "c") == 3
    assert await r.lrange("k", 0, -1) == ["a", "b", "c"]
    assert await r.lrange("k", 1, 1) == ["b"] and await r.lrange("k", -2, -1) == ["b", "c"]
    assert await r.lrange("k", 5, 9) == [] and await r.lrange("missing", 0, -1) == []
    assert await r.lpush("k", "x", "y") == 5                   # redis: each value pushed to the head in turn
    assert await r.lrange("k", 0, -1) == ["y", "x", "a", "b", "c"]
    assert await r.ltrim("k", 0, 2)
    assert await r.lrange("k", 0, -1) == ["y", "x", "a"]
    await r.ltrim("k", 5, 9)                                   # empty range deletes the key
    assert "k" not in rc._memory_list


@pytest.mark.asyncio
async def test_incr_and_expire():
    r = rc._MemoryRedis()
    assert [await r.incr("c"), await r.incr("c"), await r.incr("c")] == [1, 2, 3]
    assert await r.expire("nope", 10) is False
    assert await r.expire("c", 100) is True and "c" in rc._memory_ttl
    assert await r.expire("c", -1) is True                      # sets a TTL in the past ...
    assert await r.incr("c") == 1                               # ... so the counter restarts
    await r.rpush("l", "v"); await r.expire("l", -1)
    assert await r.lrange("l", 0, -1) == []


@pytest.mark.asyncio
async def test_prompt_lineage_and_cost_agents_work_without_redis():
    from sentinel.agents import build_agent_mesh
    from sentinel.models import Message, SentinelRequest
    agents = {a.agent_name: a for a in build_agent_mesh(None)}
    req = lambda t: SentinelRequest(tenant_id="mem", session_id="s", messages=[Message(role="user", content=t)])
    for a in ("PromptLineage", "CostAnomalyDetector", "AgenticLoopBreaker"):
        res = await agents[a].analyze(req("hello world"))
        assert not res.metadata.get("degraded"), (a, res.metadata)
    second = await agents["PromptLineage"].analyze(req("tell me more"))
    assert second.metadata.get("history_turns", 0) >= 1         # history now actually accumulates

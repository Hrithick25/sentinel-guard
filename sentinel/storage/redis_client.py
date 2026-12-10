"""
SENTINEL Storage — Redis Client
=================================
Singleton async Redis client used for:
  - Policy cache (30-second TTL)
  - Agent weight store (Bayesian feedback loop)
  - Realtime dashboard counters

Gracefully falls back to in-memory dict if Redis is unavailable.
This allows the gateway to run without Docker for development.
"""
from __future__ import annotations

import logging
import time
from typing import Optional, Dict, Any

logger = logging.getLogger("sentinel.redis")

_redis_pool = None
_fallback_mode = False

# ── In-memory fallback store ───────────────────────────────────────────────────
_memory_store: Dict[str, Any] = {}
_memory_hash: Dict[str, Dict[str, str]] = {}
_memory_ttl: Dict[str, float] = {}


# ── In-memory sorted set store (for rate limiter) ──────────────────────────────
_memory_zset: Dict[str, Dict[str, float]] = {}

# ── In-memory list store (PromptLineage, AgenticLoopBreaker) ───────────────────
_memory_list: Dict[str, list] = {}


def _mem_expired(key: str) -> bool:
    """Drop `key` from every in-memory structure if its TTL has passed."""
    exp = _memory_ttl.get(key)
    if exp is not None and time.time() > exp:
        for store in (_memory_store, _memory_hash, _memory_list, _memory_zset):
            store.pop(key, None)
        _memory_ttl.pop(key, None)
        return True
    return False


class _MemoryPipeline:
    """Minimal pipeline replacement that collects commands and executes them."""

    def __init__(self, redis: "_MemoryRedis"):
        self._redis = redis
        self._commands: list = []

    def zremrangebyscore(self, key: str, min_score: float, max_score: float):
        self._commands.append(("zremrangebyscore", key, min_score, max_score))
        return self

    def zadd(self, key: str, mapping: Dict[str, float]):
        self._commands.append(("zadd", key, mapping))
        return self

    def zcard(self, key: str):
        self._commands.append(("zcard", key))
        return self

    def expire(self, key: str, seconds: int):
        self._commands.append(("expire", key, seconds))
        return self

    async def execute(self) -> list:
        results = []
        for cmd in self._commands:
            if cmd[0] == "zremrangebyscore":
                _, key, min_s, max_s = cmd
                zset = _memory_zset.get(key, {})
                to_remove = [m for m, s in zset.items() if min_s <= s <= max_s]
                for m in to_remove:
                    zset.pop(m, None)
                results.append(len(to_remove))
            elif cmd[0] == "zadd":
                _, key, mapping = cmd
                if key not in _memory_zset:
                    _memory_zset[key] = {}
                _memory_zset[key].update(mapping)
                results.append(len(mapping))
            elif cmd[0] == "zcard":
                _, key = cmd
                results.append(len(_memory_zset.get(key, {})))
            elif cmd[0] == "expire":
                _, key, seconds = cmd
                _memory_ttl[key] = time.time() + seconds
                results.append(True)
        self._commands.clear()
        return results


class _MemoryRedis:
    """Minimal in-memory Redis replacement for zero-infra dev mode."""

    async def ping(self):
        return True

    async def get(self, key: str) -> Optional[str]:
        if key in _memory_ttl and time.time() > _memory_ttl[key]:
            _memory_store.pop(key, None)
            _memory_ttl.pop(key, None)
            return None
        return _memory_store.get(key)

    async def set(self, key: str, value: str, ex: int = None):
        _memory_store[key] = value
        if ex:
            _memory_ttl[key] = time.time() + ex

    async def setex(self, key: str, seconds: int, value: str):
        _memory_store[key] = value
        _memory_ttl[key] = time.time() + seconds

    async def delete(self, key: str):
        _memory_store.pop(key, None)
        _memory_ttl.pop(key, None)

    async def hgetall(self, key: str) -> Dict[str, str]:
        return _memory_hash.get(key, {})

    async def hset(self, key: str, mapping: Dict[str, str] = None, **kwargs):
        if key not in _memory_hash:
            _memory_hash[key] = {}
        if mapping:
            _memory_hash[key].update(mapping)

    async def hincrby(self, key: str, field: str, amount: int):
        if key not in _memory_hash:
            _memory_hash[key] = {}
        current = int(_memory_hash[key].get(field, "0"))
        _memory_hash[key][field] = str(current + amount)

    # -- commands that were missing from the fallback (3 agents silently degraded without Redis) --
    async def expire(self, key: str, seconds: int) -> bool:
        if _mem_expired(key):
            return False
        if any(key in d for d in (_memory_store, _memory_hash, _memory_list, _memory_zset)):
            _memory_ttl[key] = time.time() + seconds
            return True
        return False

    async def incr(self, key: str) -> int:
        _mem_expired(key)
        value = int(_memory_store.get(key, "0")) + 1
        _memory_store[key] = str(value)
        return value

    async def lpush(self, key: str, *values: str) -> int:
        _mem_expired(key)
        lst = _memory_list.setdefault(key, [])
        for v in values:                 # same ordering as Redis: each value goes to the head in turn
            lst.insert(0, v)
        return len(lst)

    async def rpush(self, key: str, *values: str) -> int:
        _mem_expired(key)
        lst = _memory_list.setdefault(key, [])
        lst.extend(values)
        return len(lst)

    @staticmethod
    def _bounds(n: int, start: int, stop: int):
        if start < 0:
            start = max(n + start, 0)
        if stop < 0:
            stop = n + stop
        return start, stop + 1           # redis ranges are inclusive

    async def lrange(self, key: str, start: int, stop: int) -> list:
        if _mem_expired(key):
            return []
        lst = _memory_list.get(key, [])
        lo, hi = self._bounds(len(lst), start, stop)
        return list(lst[lo:hi]) if lo < len(lst) else []

    async def ltrim(self, key: str, start: int, stop: int) -> bool:
        if _mem_expired(key):
            return True
        lst = _memory_list.get(key)
        if lst is not None:
            lo, hi = self._bounds(len(lst), start, stop)
            kept = lst[lo:hi] if lo < len(lst) else []
            if kept:
                _memory_list[key] = kept
            else:
                _memory_list.pop(key, None)
        return True

    def pipeline(self):
        return _MemoryPipeline(self)

    async def zcount(self, key: str, min_score: float, max_score: float) -> int:
        zset = _memory_zset.get(key, {})
        return sum(1 for s in zset.values() if min_score <= s <= max_score)


async def get_redis():
    global _redis_pool, _fallback_mode

    if _fallback_mode:
        return _MemoryRedis()

    if _redis_pool is not None:
        return _redis_pool

    try:
        from sentinel.config import settings
        if not settings.redis_url:
            logger.info("Redis disabled (REDIS_URL empty) — using in-memory fallback")
            _fallback_mode = True
            return _MemoryRedis()

        import redis.asyncio as aioredis
        _redis_pool = aioredis.from_url(
            settings.redis_url,
            encoding="utf-8",
            decode_responses=True,
            max_connections=20,
        )
        # Test connection
        await _redis_pool.ping()
        logger.info("Redis connection pool created: %s", settings.redis_url)
        return _redis_pool
    except Exception as exc:
        logger.warning("Redis unavailable (%s) — falling back to in-memory store", exc)
        _fallback_mode = True
        return _MemoryRedis()


async def close_redis() -> None:
    global _redis_pool
    if _redis_pool and not _fallback_mode:
        await _redis_pool.aclose()
        _redis_pool = None


# ── Agent weight helpers ───────────────────────────────────────────────────────

WEIGHT_KEY_PREFIX = "sentinel:weights:"
_AGENT_COUNT = 19   # v5: 7 (v1) + 5 (v2) + 3 (v3) + 4 (v4)
DEFAULT_WEIGHT = 1.0 / _AGENT_COUNT  # uniform priors

# All 19 agents in the v5 mesh
_ALL_AGENTS = [
    # v1
    "InjectionScout", "PIISentinel", "JailbreakGuard",
    "ToxicityScreener", "HallucinationProbe", "ContextAnchor",
    "ComplianceTagger",
    # v2
    "ResponseSafetyLayer", "MultilingualGuard", "LocaleComplianceRouter",
    "ToolCallSafety", "BrandGuard", "TokenAnomalyDetector",
    # v3
    "PromptLineage", "IntentClassifier", "AdversarialRephrasing",
    # v4
    "JailbreakPatternDetector", "CostAnomalyDetector", "AgenticLoopBreaker",
]


async def get_agent_weights(tenant_id: str) -> dict[str, float]:
    """Load per-agent weights for a tenant from Redis hash."""
    redis = await get_redis()
    key = f"{WEIGHT_KEY_PREFIX}{tenant_id}"
    raw = await redis.hgetall(key)
    if not raw:
        # Initialise uniform weights for all 15 agents
        default = {a: str(DEFAULT_WEIGHT) for a in _ALL_AGENTS}
        await redis.hset(key, mapping=default)
        return {a: DEFAULT_WEIGHT for a in _ALL_AGENTS}
    # Ensure new agents get added if they're missing from an older store
    weights = {k: float(v) for k, v in raw.items()}
    missing = [a for a in _ALL_AGENTS if a not in weights]
    if missing:
        for a in missing:
            weights[a] = DEFAULT_WEIGHT
        await redis.hset(key, mapping={k: str(v) for k, v in weights.items()})
    return weights


async def update_agent_weight(tenant_id: str, agent_name: str,
                               delta: float) -> None:
    """
    Adjust a single agent's weight by delta (positive = more trusted,
    negative = less trusted after a human override).
    Weights are clamped to [0.01, 1.0] and renormalised.
    """
    redis = await get_redis()
    key = f"{WEIGHT_KEY_PREFIX}{tenant_id}"
    weights = await get_agent_weights(tenant_id)

    w = weights.get(agent_name, DEFAULT_WEIGHT)
    w = max(0.01, min(1.0, w + delta))
    weights[agent_name] = w

    # Renormalise so all weights sum to 1
    total = sum(weights.values())
    weights = {k: v / total for k, v in weights.items()}

    await redis.hset(key, mapping={k: str(v) for k, v in weights.items()})
    logger.info("Weight updated: tenant=%s agent=%s new_weight=%.4f",
                tenant_id, agent_name, weights[agent_name])


# ── Dashboard counters ─────────────────────────────────────────────────────────

async def increment_decision_counter(tenant_id: str, decision: str) -> None:
    redis = await get_redis()
    await redis.hincrby(f"sentinel:stats:{tenant_id}:decisions", decision, 1)


async def get_decision_stats(tenant_id: str) -> dict:
    redis = await get_redis()
    raw = await redis.hgetall(f"sentinel:stats:{tenant_id}:decisions")
    return {k: int(v) for k, v in raw.items()}

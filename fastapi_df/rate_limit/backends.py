"""
Rate-limit storage backends.

Two backends are provided:

InMemoryBackend
    Stores counters in a dict.  Suitable for development or single-process
    deployments.  Counters are lost on restart.

RedisBackend
    Stores counters in Redis using atomic INCR + EXPIRE.  Correct under
    concurrent / multi-process deployments.

Both implement the same interface::

    async def is_allowed(key: str, limit: int, period: int) -> tuple[bool, RateLimitInfo]
    async def reset(key: str) -> None
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Dict, Optional, Tuple


@dataclass
class RateLimitInfo:
    """Metadata about a rate-limit decision."""

    limit: int          # max requests in window
    remaining: int      # requests remaining
    reset_at: float     # Unix timestamp when window resets
    retry_after: int    # seconds until reset (only meaningful when denied)


class InMemoryBackend:
    """Thread-safe (asyncio) in-process rate-limit store.

    Uses a fixed sliding window (tumbling per-period bucket) with
    ``time.monotonic()`` for precision.

    Not safe for multi-process deployments – use ``RedisBackend`` instead.
    """

    def __init__(self) -> None:
        # key → (count, window_start)
        self._store: Dict[str, Tuple[int, float]] = {}

    async def is_allowed(
        self, key: str, limit: int, period: int
    ) -> Tuple[bool, RateLimitInfo]:
        now = time.monotonic()
        wall_now = time.time()

        count, window_start = self._store.get(key, (0, now))

        # New window?
        if now - window_start >= period:
            count = 0
            window_start = now

        count += 1
        self._store[key] = (count, window_start)

        reset_at = wall_now + (period - (now - window_start))
        allowed = count <= limit
        remaining = max(0, limit - count)

        info = RateLimitInfo(
            limit=limit,
            remaining=remaining,
            reset_at=reset_at,
            retry_after=max(0, int(reset_at - wall_now)),
        )
        return allowed, info

    async def reset(self, key: str) -> None:
        self._store.pop(key, None)


class RedisBackend:
    """Redis-backed rate limiter using atomic INCR + EXPIRE.

    Requires an async Redis client compatible with ``redis.asyncio`` or
    ``aioredis``.

    Args:
        redis: An async Redis client instance.
        key_prefix: Prefix for all rate-limit keys. Default ``df:rl:``.

    Example::

        import redis.asyncio as aioredis
        from fastapi_df.rate_limit import RedisBackend

        redis_client = aioredis.from_url("redis://localhost")
        backend = RedisBackend(redis_client)
    """

    def __init__(self, redis, key_prefix: str = "df:rl:") -> None:
        self._redis = redis
        self._prefix = key_prefix

    async def is_allowed(
        self, key: str, limit: int, period: int
    ) -> Tuple[bool, RateLimitInfo]:
        full_key = f"{self._prefix}{key}"
        wall_now = time.time()

        pipe = self._redis.pipeline(transaction=True)
        pipe.incr(full_key)
        pipe.expire(full_key, period)
        pipe.ttl(full_key)
        results = await pipe.execute()
        count: int = results[0]
        ttl: int = max(results[2], 0)

        reset_at = wall_now + ttl
        allowed = count <= limit
        remaining = max(0, limit - count)

        info = RateLimitInfo(
            limit=limit,
            remaining=remaining,
            reset_at=reset_at,
            retry_after=ttl if not allowed else 0,
        )
        return allowed, info

    async def reset(self, key: str) -> None:
        await self._redis.delete(f"{self._prefix}{key}")

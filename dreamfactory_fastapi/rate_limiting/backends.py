"""
DreamFactory FastAPI - Rate Limit Storage Backends

Pluggable backends for rate limit counters, mirroring DreamFactory's
support for file, database, Memcached, and Redis limit stores.
"""

from __future__ import annotations

import asyncio
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class RateLimitResult:
    """Result of a rate limit check."""
    allowed: bool
    limit: int
    remaining: int
    reset_at: float  # Unix timestamp when the window resets
    retry_after: Optional[int] = None  # Seconds until requests are allowed again


class RateLimitBackend(ABC):
    """Abstract interface for rate limit storage."""

    @abstractmethod
    async def check_and_increment(self, key: str, max_requests: int, period_seconds: int) -> RateLimitResult:
        """Check current count and increment. Returns result with allowed/remaining info."""
        ...

    @abstractmethod
    async def reset(self, key: str) -> None:
        """Reset the counter for a key."""
        ...

    @abstractmethod
    async def get_count(self, key: str) -> int:
        """Get current request count for a key."""
        ...


class InMemoryBackend(RateLimitBackend):
    """In-memory rate limit backend using sliding window counters.

    Suitable for single-process deployments and development.
    """

    def __init__(self):
        # key -> list of request timestamps
        self._windows: dict[str, list[float]] = {}
        self._lock = asyncio.Lock()

    async def check_and_increment(self, key: str, max_requests: int, period_seconds: int) -> RateLimitResult:
        async with self._lock:
            now = time.time()
            window_start = now - period_seconds

            # Get or create the window
            if key not in self._windows:
                self._windows[key] = []

            # Prune expired entries
            self._windows[key] = [t for t in self._windows[key] if t > window_start]

            current_count = len(self._windows[key])
            reset_at = now + period_seconds

            if current_count >= max_requests:
                # Find earliest expiring entry to calculate retry_after
                if self._windows[key]:
                    retry_after = int(self._windows[key][0] + period_seconds - now) + 1
                else:
                    retry_after = period_seconds
                return RateLimitResult(
                    allowed=False,
                    limit=max_requests,
                    remaining=0,
                    reset_at=reset_at,
                    retry_after=retry_after,
                )

            # Record this request
            self._windows[key].append(now)
            return RateLimitResult(
                allowed=True,
                limit=max_requests,
                remaining=max_requests - current_count - 1,
                reset_at=reset_at,
            )

    async def reset(self, key: str) -> None:
        async with self._lock:
            self._windows.pop(key, None)

    async def get_count(self, key: str) -> int:
        async with self._lock:
            return len(self._windows.get(key, []))


class RedisBackend(RateLimitBackend):
    """Redis-backed rate limit backend using sliding window log algorithm.

    Production-ready backend suitable for multi-process and distributed deployments.
    Requires an async Redis client (e.g., redis.asyncio.Redis).
    """

    def __init__(self, redis_client: Any, key_prefix: str = "df:limit:"):
        self._redis = redis_client
        self._prefix = key_prefix

    def _full_key(self, key: str) -> str:
        return f"{self._prefix}{key}"

    async def check_and_increment(self, key: str, max_requests: int, period_seconds: int) -> RateLimitResult:
        full_key = self._full_key(key)
        now = time.time()
        window_start = now - period_seconds

        pipe = self._redis.pipeline()
        # Remove entries outside the window
        pipe.zremrangebyscore(full_key, 0, window_start)
        # Count entries in the window
        pipe.zcard(full_key)
        # Add the current request (score = timestamp, member = unique)
        pipe.zadd(full_key, {f"{now}:{id(pipe)}": now})
        # Set TTL on the key
        pipe.expire(full_key, period_seconds + 1)
        results = await pipe.execute()

        current_count = results[1]  # count BEFORE adding
        reset_at = now + period_seconds

        if current_count >= max_requests:
            # Remove the entry we just added since we're denying
            await self._redis.zrem(full_key, f"{now}:{id(pipe)}")
            # Get the oldest entry to calculate retry_after
            oldest = await self._redis.zrange(full_key, 0, 0, withscores=True)
            retry_after = period_seconds
            if oldest:
                retry_after = int(oldest[0][1] + period_seconds - now) + 1
            return RateLimitResult(
                allowed=False,
                limit=max_requests,
                remaining=0,
                reset_at=reset_at,
                retry_after=max(retry_after, 1),
            )

        return RateLimitResult(
            allowed=True,
            limit=max_requests,
            remaining=max_requests - current_count - 1,
            reset_at=reset_at,
        )

    async def reset(self, key: str) -> None:
        await self._redis.delete(self._full_key(key))

    async def get_count(self, key: str) -> int:
        now = time.time()
        # We can't know the period here, so just return total entries
        return await self._redis.zcard(self._full_key(key))

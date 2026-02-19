"""
Rate-limit enforcement middleware.

``RateLimitMiddleware`` sits in the ASGI stack and enforces limits *before*
route handlers run.  It resolves limits from the database (or falls back to
the global default), sets informative response headers, and returns ``429``
when the limit is exceeded.

Response headers (RFC 6585 / IETF draft-ietf-httpapi-ratelimit-headers):
  - ``X-RateLimit-Limit``      – window size
  - ``X-RateLimit-Remaining``  – requests left in current window
  - ``X-RateLimit-Reset``      – UTC epoch when window resets
  - ``Retry-After``            – seconds to wait (only on 429)
"""
from __future__ import annotations

import fnmatch
import json
from typing import Callable, Optional, Sequence, Tuple

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp

from fastapi_df.models import RateLimit, User
from fastapi_df.rate_limit.backends import InMemoryBackend, RateLimitInfo


class RateLimitMiddleware(BaseHTTPMiddleware):
    """ASGI middleware that enforces per-user / per-role / global rate limits.

    Args:
        app:                ASGI application.
        backend:            Storage backend (``InMemoryBackend`` or ``RedisBackend``).
        get_session:        Async callable ``() → AsyncSession``.
        default_limit:      Global fallback requests-per-window.  ``None`` = no limit.
        default_period:     Global fallback window in seconds.  Default 60.
        exclude_paths:      Path prefixes that bypass rate limiting (e.g. ``["/health"]``).
    """

    def __init__(
        self,
        app: ASGIApp,
        backend,
        get_session: Callable,
        default_limit: Optional[int] = None,
        default_period: int = 60,
        exclude_paths: Sequence[str] = (),
    ) -> None:
        super().__init__(app)
        self._backend = backend
        self._get_session = get_session
        self._default_limit = default_limit
        self._default_period = default_period
        self._exclude_paths = list(exclude_paths)

    # ------------------------------------------------------------------

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        # Skip excluded paths
        path = request.url.path
        for prefix in self._exclude_paths:
            if path.startswith(prefix):
                return await call_next(request)

        user: Optional[User] = getattr(request.state, "df_user", None)

        limit, period = await self._resolve_limit(request, user)

        if limit is None:
            # No limit configured
            return await call_next(request)

        cache_key = self._build_key(request, user)
        allowed, info = await self._backend.is_allowed(cache_key, limit, period)

        response = await call_next(request) if allowed else JSONResponse(
            status_code=429,
            content={"detail": "Rate limit exceeded", "retry_after": info.retry_after},
        )

        self._add_headers(response, info, allowed)
        return response

    # ------------------------------------------------------------------

    async def _resolve_limit(
        self, request: Request, user: Optional[User]
    ) -> Tuple[Optional[int], int]:
        """Find the most specific rate-limit rule for this request."""
        if user is None:
            return self._default_limit, self._default_period

        # Lazy-load session from state (set by DFMiddleware)
        db: Optional[AsyncSession] = getattr(request.state, "df_db", None)
        if db is None:
            return self._default_limit, self._default_period

        path = request.url.path
        role_ids = [r.id for r in user.roles] if user.roles else []

        # Fetch active rules ordered by priority (most specific first)
        stmt = (
            select(RateLimit)
            .where(RateLimit.is_active == True)
            .order_by(RateLimit.priority.asc())
        )
        result = await db.execute(stmt)
        rules: list[RateLimit] = list(result.scalars().all())

        # Match: user-specific first, then role, then global endpoint pattern
        for rule in rules:
            if rule.user_id is not None and rule.user_id != user.id:
                continue
            if rule.role_id is not None and rule.role_id not in role_ids:
                continue
            if rule.endpoint is not None and not fnmatch.fnmatch(path, rule.endpoint):
                continue
            return rule.requests, rule.period

        return self._default_limit, self._default_period

    def _build_key(self, request: Request, user: Optional[User]) -> str:
        identity = f"u:{user.id}" if user else f"ip:{request.client.host}"
        return f"{identity}:{request.url.path}"

    @staticmethod
    def _add_headers(response: Response, info: RateLimitInfo, allowed: bool) -> None:
        response.headers["X-RateLimit-Limit"] = str(info.limit)
        response.headers["X-RateLimit-Remaining"] = str(info.remaining)
        response.headers["X-RateLimit-Reset"] = str(int(info.reset_at))
        if not allowed:
            response.headers["Retry-After"] = str(info.retry_after)

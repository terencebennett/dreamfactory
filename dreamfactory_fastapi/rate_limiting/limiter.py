"""
DreamFactory FastAPI - Rate Limiter Core

Orchestrates rate limit checks across multiple rules (global, role, user,
service, etc.), matching DreamFactory's hierarchical rate limiting.
"""

from __future__ import annotations

from typing import Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import RateLimitConfig
from ..exceptions import RateLimitExceededError
from .backends import InMemoryBackend, RateLimitBackend, RateLimitResult
from .models import LimitType, RateLimitRule


class RateLimiter:
    """Hierarchical rate limiter matching DreamFactory's multi-level limit system."""

    def __init__(self, config: RateLimitConfig | None = None, backend: RateLimitBackend | None = None):
        self.config = config or RateLimitConfig()
        self.backend = backend or InMemoryBackend()

    async def check(
        self,
        session: AsyncSession,
        user_id: Optional[int] = None,
        role_id: Optional[int] = None,
        service: Optional[str] = None,
        api_key_id: Optional[int] = None,
    ) -> list[RateLimitResult]:
        """Check all applicable rate limits for the given request context.

        Evaluates rules in priority order: user > role+service > role > service > api_key > global.
        Raises RateLimitExceededError if any limit is exceeded.

        Returns list of results for all checked rules (for header population).
        """
        if not self.config.enabled:
            return []

        # Load all active rules
        rules = await self._load_applicable_rules(
            session, user_id=user_id, role_id=role_id,
            service=service, api_key_id=api_key_id,
        )

        results: list[RateLimitResult] = []
        for rule in rules:
            cache_key = rule.build_cache_key(
                request_user_id=user_id,
                request_role_id=role_id,
                request_service=service,
                request_api_key_id=api_key_id,
            )
            result = await self.backend.check_and_increment(
                cache_key, rule.max_requests, rule.period_seconds
            )
            results.append(result)
            if not result.allowed:
                raise RateLimitExceededError(
                    limit=rule.max_requests,
                    period=rule.period_seconds,
                    retry_after=result.retry_after,
                )

        # If no rules matched but a default limit is configured, apply it
        if not rules and self.config.default_limit > 0:
            default_key = f"df:limit:default:{user_id or 'anon'}"
            default_period = self.config.default_period_minutes * 60
            result = await self.backend.check_and_increment(
                default_key, self.config.default_limit, default_period
            )
            results.append(result)
            if not result.allowed:
                raise RateLimitExceededError(
                    limit=self.config.default_limit,
                    period=default_period,
                    retry_after=result.retry_after,
                )

        return results

    async def _load_applicable_rules(
        self,
        session: AsyncSession,
        user_id: Optional[int] = None,
        role_id: Optional[int] = None,
        service: Optional[str] = None,
        api_key_id: Optional[int] = None,
    ) -> list[RateLimitRule]:
        """Load all rate limit rules that apply to the given request context."""
        conditions = [RateLimitRule.is_active.is_(True)]

        # Build OR conditions for matching rules
        from sqlalchemy import or_
        type_conditions = [RateLimitRule.limit_type == LimitType.GLOBAL]

        if user_id is not None:
            type_conditions.append(
                (RateLimitRule.limit_type == LimitType.USER) & (RateLimitRule.user_id == user_id)
            )
        if role_id is not None:
            type_conditions.append(
                (RateLimitRule.limit_type == LimitType.ROLE) & (RateLimitRule.role_id == role_id)
            )
        if service is not None:
            type_conditions.append(
                (RateLimitRule.limit_type == LimitType.SERVICE) & (RateLimitRule.service == service)
            )
        if role_id is not None and service is not None:
            type_conditions.append(
                (RateLimitRule.limit_type == LimitType.ROLE_SERVICE)
                & (RateLimitRule.role_id == role_id)
                & (RateLimitRule.service == service)
            )
        if api_key_id is not None:
            type_conditions.append(
                (RateLimitRule.limit_type == LimitType.API_KEY)
                & (RateLimitRule.api_key_id == api_key_id)
            )

        conditions.append(or_(*type_conditions))

        result = await session.execute(
            select(RateLimitRule).where(*conditions)
        )
        return list(result.scalars().all())

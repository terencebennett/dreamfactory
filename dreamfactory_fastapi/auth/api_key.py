"""
DreamFactory FastAPI - API Key Management

Validates application API keys, mirroring DreamFactory's per-app API key system.
"""

from __future__ import annotations

from typing import Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..exceptions import InvalidAPIKeyError


class APIKeyManager:
    """Validates API keys against the df_app table."""

    # Header and query-param names matching DreamFactory conventions
    HEADER_NAME = "X-DreamFactory-API-Key"
    QUERY_PARAM = "api_key"

    async def validate(self, api_key: str, session: AsyncSession) -> "App":
        """Look up and validate an API key.

        Returns the App ORM object if valid.
        Raises InvalidAPIKeyError otherwise.
        """
        from .models import App

        result = await session.execute(
            select(App).where(App.api_key == api_key, App.is_active.is_(True))
        )
        app = result.scalar_one_or_none()
        if app is None:
            raise InvalidAPIKeyError()
        return app

    def extract_key(self, headers: dict, query_params: dict) -> Optional[str]:
        """Extract API key from request headers or query params."""
        key = headers.get(self.HEADER_NAME.lower()) or headers.get(self.HEADER_NAME)
        if not key:
            key = query_params.get(self.QUERY_PARAM)
        return key or None

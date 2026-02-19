"""
DreamFactory FastAPI - Auth Dependencies

FastAPI dependency functions for injecting authenticated user context.
These mirror DreamFactory's Authenticate middleware behavior.
"""

from __future__ import annotations

from typing import Optional

from fastapi import Depends, Query, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from ..exceptions import AuthenticationError, ForbiddenError

# Security scheme for OpenAPI docs
_bearer_scheme = HTTPBearer(auto_error=False)


def _extract_token(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer_scheme),
) -> Optional[str]:
    """Extract JWT from Authorization header, X-DreamFactory-Session-Token, or query param."""
    if credentials and credentials.credentials:
        return credentials.credentials
    # DreamFactory-style session token header
    token = request.headers.get("X-DreamFactory-Session-Token")
    if token:
        return token
    # Query parameter fallback
    return request.query_params.get("session_token")


async def get_current_user(
    request: Request,
    token: Optional[str] = Depends(_extract_token),
):
    """Dependency: returns the authenticated User or raises 401.

    Looks up the JWT manager and database session from app state.
    """
    if not token:
        raise AuthenticationError()

    df = request.app.state.dreamfactory
    payload = df.jwt_manager.decode_token(token)

    user_id = payload.get("user_id")
    if user_id is None:
        raise AuthenticationError("Token missing user_id claim.")

    from .models import User
    from sqlalchemy import select

    async with df.database.session() as session:
        result = await session.execute(select(User).where(User.id == user_id))
        user = result.scalar_one_or_none()

    if user is None or not user.is_active:
        raise AuthenticationError("User not found or inactive.")

    # Attach to request state for downstream use
    request.state.user = user
    request.state.token_payload = payload
    return user


async def get_optional_user(
    request: Request,
    token: Optional[str] = Depends(_extract_token),
):
    """Dependency: returns the authenticated User or None (no error if unauthenticated)."""
    if not token:
        request.state.user = None
        return None
    try:
        return await get_current_user.__wrapped__(request, token) if hasattr(get_current_user, '__wrapped__') else await _resolve_user(request, token)
    except AuthenticationError:
        request.state.user = None
        return None


async def _resolve_user(request: Request, token: str):
    """Internal helper to resolve user from token without raising on failure."""
    df = request.app.state.dreamfactory
    try:
        payload = df.jwt_manager.decode_token(token)
    except Exception:
        return None

    user_id = payload.get("user_id")
    if user_id is None:
        return None

    from .models import User
    from sqlalchemy import select

    async with df.database.session() as session:
        result = await session.execute(select(User).where(User.id == user_id))
        user = result.scalar_one_or_none()

    if user is None or not user.is_active:
        return None

    request.state.user = user
    request.state.token_payload = payload
    return user


async def require_admin(
    user=Depends(get_current_user),
):
    """Dependency: requires the current user to be an admin."""
    if not user.is_admin:
        raise ForbiddenError("Admin access required.")
    return user


async def require_api_key(request: Request):
    """Dependency: validates the API key and attaches the App to request state."""
    df = request.app.state.dreamfactory
    key = df.api_key_manager.extract_key(
        dict(request.headers), dict(request.query_params)
    )
    if not key:
        raise AuthenticationError("API key required.")

    async with df.database.session() as session:
        app = await df.api_key_manager.validate(key, session)
    request.state.app = app
    return app

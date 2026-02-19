"""
FastAPI dependency functions for authentication.

These are thin wrappers; the heavy lifting lives in the backends.
They are constructed by ``DreamFactory`` and injected into your routes via
``Depends()``.
"""
from __future__ import annotations

from typing import Optional

from fastapi import HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from fastapi_df.models import User


def get_current_user(optional: bool = False):
    """Return a FastAPI dependency that resolves the current authenticated user.

    Args:
        optional: If ``True`` return ``None`` instead of raising 401 when no
                  credentials are present.  Useful for routes that behave
                  differently for guests.

    The returned dependency reads ``request.state.df_user`` which is set by
    ``DFMiddleware`` before the route handler runs.
    """

    async def _dep(request: Request) -> Optional[User]:
        user: Optional[User] = getattr(request.state, "df_user", None)
        if user is None and not optional:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Not authenticated",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return user

    return _dep


def require_auth(request: Request) -> User:
    """Shortcut dependency – raises 401 if user is not authenticated."""
    user: Optional[User] = getattr(request.state, "df_user", None)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user

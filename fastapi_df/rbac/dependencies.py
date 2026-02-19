"""
FastAPI dependency factories for RBAC.

All factories return a ``Depends``-compatible async callable that:
  1. Resolves the current user (raises 401 if unauthenticated).
  2. Checks the requested role/permission (raises 403 if denied).
  3. Returns the ``User`` so route handlers can use it directly.

Example::

    from fastapi_df import DreamFactory

    df = DreamFactory(app, ...)

    @app.delete("/users/{user_id}")
    async def delete_user(
        user_id: int,
        actor = Depends(df.require_permission("users.delete")),
    ):
        ...
"""
from __future__ import annotations

from typing import Optional, Sequence

from fastapi import HTTPException, Request, status

from fastapi_df.models import User


def require_permission(*permissions: str, require_all: bool = False):
    """Dependency factory: require one (or all) named permissions.

    Args:
        permissions:  One or more permission strings.
        require_all:  If ``True`` the user must hold **every** permission.
                      Default ``False`` (any one permission is sufficient).

    Returns a FastAPI dependency that yields the resolved ``User``.
    """
    _perms = list(permissions)

    async def _dep(request: Request) -> User:
        user: Optional[User] = getattr(request.state, "df_user", None)
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Not authenticated",
                headers={"WWW-Authenticate": "Bearer"},
            )
        if user.is_admin:
            return user

        if require_all:
            missing = [p for p in _perms if not user.has_permission(p)]
            if missing:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Missing permissions: {', '.join(missing)}",
                )
        else:
            if not any(user.has_permission(p) for p in _perms):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Requires one of: {', '.join(_perms)}",
                )
        return user

    return _dep


def require_role(*roles: str, require_all: bool = False):
    """Dependency factory: require one (or all) named roles.

    Args:
        roles:       One or more role names.
        require_all: If ``True`` the user must hold **every** role.
    """
    _roles = list(roles)

    async def _dep(request: Request) -> User:
        user: Optional[User] = getattr(request.state, "df_user", None)
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Not authenticated",
                headers={"WWW-Authenticate": "Bearer"},
            )
        if user.is_admin:
            return user

        if require_all:
            missing = [r for r in _roles if not user.has_role(r)]
            if missing:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Missing roles: {', '.join(missing)}",
                )
        else:
            if not any(user.has_role(r) for r in _roles):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Requires one of these roles: {', '.join(_roles)}",
                )
        return user

    return _dep


def require_admin():
    """Dependency: user must be a super-admin (``is_admin=True``)."""

    async def _dep(request: Request) -> User:
        user: Optional[User] = getattr(request.state, "df_user", None)
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Not authenticated",
                headers={"WWW-Authenticate": "Bearer"},
            )
        if not user.is_admin:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Admin access required",
            )
        return user

    return _dep

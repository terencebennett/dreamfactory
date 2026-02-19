"""
DreamFactory FastAPI - RBAC Enforcement

Core RBAC logic that checks whether a user's role grants access
to a given service + component + HTTP verb combination.
"""

from __future__ import annotations

from typing import Optional

from fastapi import Depends, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from ..config import RBACConfig
from ..exceptions import ForbiddenError, RoleAccessDeniedError
from .models import Role, RoleServiceAccess


class RBACEnforcer:
    """Evaluates access rules for a given user/role against a service request."""

    def __init__(self, config: RBACConfig | None = None):
        self.config = config or RBACConfig()

    async def check_access(
        self,
        role_id: Optional[int],
        is_admin: bool,
        service: str,
        component: Optional[str],
        verb: str,
        session: AsyncSession,
    ) -> bool:
        """Check if a role has access to a service/component with the given verb.

        Args:
            role_id: User's role ID (None means no role assigned)
            is_admin: Whether the user is a system admin
            service: Service name being accessed
            component: Resource path within the service (optional)
            verb: HTTP method (GET, POST, PUT, PATCH, DELETE)
            session: Database session

        Returns:
            True if access is granted.

        Raises:
            RoleAccessDeniedError: If access is denied.
        """
        if not self.config.enabled:
            return True

        # Admins bypass RBAC if configured
        if is_admin and self.config.admin_bypass:
            return True

        if role_id is None:
            raise RoleAccessDeniedError(service=service)

        # Load the role with its service access rules
        result = await session.execute(
            select(Role)
            .where(Role.id == role_id, Role.is_active.is_(True))
            .options(selectinload(Role.service_accesses))
        )
        role = result.scalar_one_or_none()

        if role is None:
            raise RoleAccessDeniedError(service=service)

        # Check each access rule
        for access in role.service_accesses:
            if access.service != service and access.service != "*":
                continue
            if not access.matches_component(component):
                continue
            if access.allows_verb(verb):
                return True

        raise RoleAccessDeniedError(role=role.name, service=service)

    def parse_service_from_path(self, path: str, api_prefix: str = "/api/v2") -> tuple[str, Optional[str]]:
        """Extract service name and component from a request path.

        Given path "/api/v2/db/_table/contacts/5" with prefix "/api/v2":
        Returns ("db", "_table/contacts/5")
        """
        # Strip API prefix
        if path.startswith(api_prefix):
            path = path[len(api_prefix):]
        path = path.strip("/")

        if not path:
            return ("", None)

        parts = path.split("/", 1)
        service = parts[0]
        component = parts[1] if len(parts) > 1 else None
        return (service, component)


# ---------------------------------------------------------------------------
# FastAPI dependency functions
# ---------------------------------------------------------------------------

def require_role(*role_names: str):
    """Dependency factory: require the user to have one of the named roles."""
    async def _dep(request: Request):
        user = getattr(request.state, "user", None)
        if user is None:
            raise ForbiddenError("Authentication required.")
        if user.is_admin:
            return user
        role = getattr(user, "role", None)
        if role is None or role.name not in role_names:
            raise ForbiddenError(f"One of these roles is required: {', '.join(role_names)}")
        return user
    return _dep


def require_service_access(service: str, component: Optional[str] = None):
    """Dependency factory: require the user's role to grant access to a specific service."""
    async def _dep(request: Request):
        user = getattr(request.state, "user", None)
        if user is None:
            raise ForbiddenError("Authentication required.")

        df = request.app.state.dreamfactory
        async with df.database.session() as session:
            await df.rbac_enforcer.check_access(
                role_id=user.role_id,
                is_admin=user.is_admin,
                service=service,
                component=component,
                verb=request.method,
                session=session,
            )
        return user
    return _dep

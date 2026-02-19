"""
DreamFactory FastAPI - RBAC Middleware

Automatically enforces RBAC on every request passing through the API prefix.
This mirrors DreamFactory's Authenticate middleware's role-checking behavior.
"""

from __future__ import annotations

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response

from ..exceptions import DreamFactoryException, ForbiddenError, dreamfactory_exception_handler


class RBACMiddleware(BaseHTTPMiddleware):
    """Middleware that enforces RBAC on all API routes.

    Skips enforcement for:
    - Non-API routes (paths not starting with the configured api_prefix)
    - Requests already denied by auth middleware
    - OPTIONS requests (CORS preflight)
    """

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        df = getattr(request.app.state, "dreamfactory", None)
        if df is None or not df.config.rbac.enabled:
            return await call_next(request)

        # Skip non-API paths and CORS preflight
        api_prefix = df.config.api_prefix
        if not request.url.path.startswith(api_prefix) or request.method == "OPTIONS":
            return await call_next(request)

        # User must have been set by auth middleware/dependency
        user = getattr(request.state, "user", None)
        if user is None:
            # No user context — let the auth layer handle it
            return await call_next(request)

        # Parse service and component from path
        service, component = df.rbac_enforcer.parse_service_from_path(
            request.url.path, api_prefix
        )

        if not service:
            return await call_next(request)

        try:
            async with df.database.session() as session:
                await df.rbac_enforcer.check_access(
                    role_id=user.role_id,
                    is_admin=user.is_admin,
                    service=service,
                    component=component,
                    verb=request.method,
                    session=session,
                )
        except DreamFactoryException as exc:
            return await dreamfactory_exception_handler(request, exc)

        return await call_next(request)

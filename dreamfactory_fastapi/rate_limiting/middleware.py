"""
DreamFactory FastAPI - Rate Limit Middleware

Automatically enforces rate limits on every API request, populating
standard rate-limit response headers.
"""

from __future__ import annotations

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response

from ..exceptions import DreamFactoryException, dreamfactory_exception_handler


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Middleware that enforces rate limits and adds rate-limit headers to responses."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        df = getattr(request.app.state, "dreamfactory", None)
        if df is None or not df.config.rate_limit.enabled:
            return await call_next(request)

        # Skip non-API paths and preflight
        api_prefix = df.config.api_prefix
        if not request.url.path.startswith(api_prefix) or request.method == "OPTIONS":
            return await call_next(request)

        # Extract context from request state (set by auth middleware/dependencies)
        user = getattr(request.state, "user", None)
        app = getattr(request.state, "app", None)

        user_id = user.id if user else None
        role_id = user.role_id if user else None
        api_key_id = app.id if app else None

        # Parse service from path
        service, _ = df.rbac_enforcer.parse_service_from_path(
            request.url.path, api_prefix
        )

        try:
            async with df.database.session() as session:
                results = await df.rate_limiter.check(
                    session,
                    user_id=user_id,
                    role_id=role_id,
                    service=service or None,
                    api_key_id=api_key_id,
                )
        except DreamFactoryException as exc:
            return await dreamfactory_exception_handler(request, exc)

        # Proceed with the request
        response = await call_next(request)

        # Add rate-limit headers from the most restrictive result
        if results:
            # Use the result with the lowest remaining count
            most_restrictive = min(results, key=lambda r: r.remaining)
            response.headers["X-RateLimit-Limit"] = str(most_restrictive.limit)
            response.headers["X-RateLimit-Remaining"] = str(max(most_restrictive.remaining, 0))
            response.headers["X-RateLimit-Reset"] = str(int(most_restrictive.reset_at))

        return response

"""
DreamFactory FastAPI - Identity Pass-Through Middleware

Automatically builds identity context for every authenticated request,
making it available for downstream service calls.
"""

from __future__ import annotations

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response


class IdentityMiddleware(BaseHTTPMiddleware):
    """Middleware that builds and attaches identity context to each request.

    After auth middleware has set request.state.user, this middleware
    creates an IdentityContext and attaches it to request.state.identity.
    """

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        df = getattr(request.app.state, "dreamfactory", None)
        if df is None or not df.config.identity.enabled:
            return await call_next(request)

        user = getattr(request.state, "user", None)
        app = getattr(request.state, "app", None)
        token_payload = getattr(request.state, "token_payload", None)

        if user is not None or app is not None:
            request_headers = dict(request.headers)
            identity_ctx = df.identity_passthrough.build_context(
                user=user,
                app=app,
                token_payload=token_payload,
                request_headers=request_headers,
            )
            request.state.identity = identity_ctx
        else:
            request.state.identity = None

        response = await call_next(request)

        # Optionally add identity headers to the response for debugging/transparency
        identity = getattr(request.state, "identity", None)
        if identity and df.config.debug:
            for key, value in identity.to_headers(df.config.identity.header_prefix).items():
                if not key.startswith(("Authorization", "X-Forwarded")):
                    response.headers[f"X-Debug-{key}"] = value

        return response

"""
DFMiddleware – authentication resolution middleware.

Runs before every request and:
  1. Opens a database session and stores it at ``request.state.df_db``.
  2. Tries each auth backend in order; stores the resolved ``User`` (or
     ``None``) at ``request.state.df_user``.
  3. Ensures the session is committed / rolled back / closed after the
     response is sent.

Downstream middleware (``RateLimitMiddleware``) and route dependencies
both read from ``request.state`` rather than opening their own sessions.
"""
from __future__ import annotations

from typing import Callable, Sequence, Optional

from fastapi import HTTPException, Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp


class DFMiddleware(BaseHTTPMiddleware):
    """Resolve authentication and attach session to every request.

    Args:
        app:          ASGI application.
        session_factory: Async callable ``() → AsyncSession``.
        backends:     Ordered list of auth backends to try.  First match wins.
        exclude_paths: Path prefixes that skip auth (e.g. ``["/health"]``).
    """

    def __init__(
        self,
        app: ASGIApp,
        session_factory: Callable,
        backends: Sequence,
        exclude_paths: Sequence[str] = (),
    ) -> None:
        super().__init__(app)
        self._session_factory = session_factory
        self._backends = list(backends)
        self._exclude = list(exclude_paths)

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        path = request.url.path

        # Paths that bypass auth entirely (health checks, docs, etc.)
        excluded = any(path.startswith(p) for p in self._exclude)

        async with self._session_factory() as session:
            request.state.df_db = session
            request.state.df_user = None

            if not excluded:
                auth_error: Optional[HTTPException] = None
                for backend in self._backends:
                    try:
                        user = await backend.authenticate(request, session)
                    except HTTPException as exc:
                        # A backend explicitly rejected the credentials (e.g. invalid API key,
                        # expired token).  Stop trying further backends and return the error.
                        auth_error = exc
                        break
                    if user is not None:
                        request.state.df_user = user
                        break

                if auth_error is not None:
                    headers = dict(auth_error.headers or {})
                    return JSONResponse(
                        {"detail": auth_error.detail},
                        status_code=auth_error.status_code,
                        headers=headers,
                    )

            response = await call_next(request)

            try:
                await session.commit()
            except Exception:
                await session.rollback()
                raise

        return response

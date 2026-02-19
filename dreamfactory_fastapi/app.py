"""
DreamFactory FastAPI Extension - Application Factory

Provides the main integration class and app factory that wires together
all DreamFactory capabilities (auth, RBAC, rate limiting, identity pass-through)
into a FastAPI application.
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import AsyncGenerator, Optional

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .auth.api_key import APIKeyManager
from .auth.jwt import JWTManager
from .config import DreamFactoryConfig
from .database import Database
from .exceptions import DreamFactoryException, dreamfactory_exception_handler
from .identity.middleware import IdentityMiddleware
from .identity.passthrough import IdentityPassThrough
from .rate_limiting.backends import InMemoryBackend, RateLimitBackend
from .rate_limiting.limiter import RateLimiter
from .rate_limiting.middleware import RateLimitMiddleware
from .rbac.enforcement import RBACEnforcer
from .rbac.middleware import RBACMiddleware

logger = logging.getLogger("dreamfactory_fastapi")


class DreamFactoryFastAPI:
    """Central integration class that holds all DreamFactory components.

    Attached to app.state.dreamfactory for access from middleware and dependencies.
    """

    def __init__(
        self,
        config: DreamFactoryConfig | None = None,
        rate_limit_backend: RateLimitBackend | None = None,
    ):
        self.config = config or DreamFactoryConfig.from_env()
        self.database = Database(self.config.database)
        self.jwt_manager = JWTManager(self.config.jwt)
        self.api_key_manager = APIKeyManager()
        self.rbac_enforcer = RBACEnforcer(self.config.rbac)
        self.rate_limiter = RateLimiter(
            self.config.rate_limit,
            backend=rate_limit_backend or InMemoryBackend(),
        )
        self.identity_passthrough = IdentityPassThrough(self.config.identity)

    async def startup(self) -> None:
        """Initialize database tables and other resources."""
        await self.database.create_tables()
        logger.info("DreamFactory FastAPI extension initialized.")

    async def shutdown(self) -> None:
        """Clean up resources."""
        await self.database.close()
        logger.info("DreamFactory FastAPI extension shut down.")


def create_app(
    config: DreamFactoryConfig | None = None,
    rate_limit_backend: RateLimitBackend | None = None,
    include_auth_routes: bool = True,
    **fastapi_kwargs,
) -> FastAPI:
    """Create a fully configured FastAPI application with DreamFactory capabilities.

    This is the main entry point for using the extension. It sets up:
    - JWT + API key authentication
    - Universal RBAC middleware
    - Hierarchical rate limiting
    - Identity pass-through
    - CORS
    - Error handlers

    Args:
        config: DreamFactory configuration (reads from env if not provided)
        rate_limit_backend: Custom rate limit storage backend
        include_auth_routes: Whether to include built-in /auth/* routes
        **fastapi_kwargs: Additional kwargs passed to FastAPI()

    Returns:
        Configured FastAPI application instance.
    """
    df = DreamFactoryFastAPI(config=config, rate_limit_backend=rate_limit_backend)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncGenerator:
        await df.startup()
        yield
        await df.shutdown()

    app = FastAPI(
        title=df.config.app_name,
        lifespan=lifespan,
        **fastapi_kwargs,
    )

    # Attach DreamFactory state
    app.state.dreamfactory = df

    # Register exception handlers
    app.add_exception_handler(DreamFactoryException, dreamfactory_exception_handler)

    # Add middleware (order matters — last added runs first)
    # 1. Identity pass-through (innermost — runs after auth/RBAC)
    app.add_middleware(IdentityMiddleware)

    # 2. Rate limiting
    if df.config.rate_limit.enabled:
        app.add_middleware(RateLimitMiddleware)

    # 3. RBAC enforcement
    if df.config.rbac.enabled:
        app.add_middleware(RBACMiddleware)

    # 4. CORS (outermost)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=df.config.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=[
            "X-RateLimit-Limit",
            "X-RateLimit-Remaining",
            "X-RateLimit-Reset",
        ],
    )

    # Include built-in auth routes
    if include_auth_routes:
        from .routes import auth_router
        app.include_router(auth_router, prefix=f"{df.config.api_prefix}/auth", tags=["auth"])

    return app

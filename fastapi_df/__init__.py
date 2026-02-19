"""
fastapi-df – DreamFactory-grade RBAC, auth, and rate limiting for FastAPI.

Quickstart
----------

.. code-block:: python

    from fastapi import FastAPI, Depends
    from fastapi_df import DreamFactory

    app = FastAPI()
    df = DreamFactory(
        app,
        db_url="sqlite+aiosqlite:///./df.db",
        secret_key="change-me-in-production",
    )

    # ── protected routes ──────────────────────────────────────────────────────

    @app.get("/public")
    async def public():
        return {"hello": "world"}

    @app.get("/private")
    async def private(user=Depends(df.require_auth)):
        return {"hello": user.username}

    @app.get("/admin-only")
    async def admin_only(user=Depends(df.require_admin())):
        return {"hello": user.username}

    @app.delete("/items/{id}")
    async def delete_item(id: int, user=Depends(df.require_permission("items.delete"))):
        ...

    @app.get("/reports")
    async def reports(user=Depends(df.require_role("analyst", "admin"))):
        ...

Identity pass-through (proxying to downstream services)
--------------------------------------------------------

.. code-block:: python

    import httpx
    from fastapi_df.auth.passthrough import IdentityPassthrough

    passthrough = IdentityPassthrough(secret="shared-secret")

    @app.get("/proxy")
    async def proxy(user=Depends(df.require_auth)):
        headers = passthrough.build_headers(user)
        async with httpx.AsyncClient() as c:
            resp = await c.get("http://downstream/data", headers=headers)
        return resp.json()

Admin API
---------

Once mounted, the following endpoints are available at ``/df``:

  POST   /df/auth/login           login → JWT
  POST   /df/auth/register        register new user
  GET    /df/me                   current user profile
  POST   /df/me/api-keys          create an API key for yourself
  GET    /df/admin/users          list users     [admin]
  POST   /df/admin/users          create user    [admin]
  ...    (see admin_router.py for full list)
"""
from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Callable, Optional, Sequence, Union

from fastapi import Depends, FastAPI, Request
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from fastapi_df.auth.backends import APIKeyBackend, JWTBackend
from fastapi_df.auth.dependencies import get_current_user, require_auth
from fastapi_df.auth.passthrough import IdentityPassthrough
from fastapi_df.middleware import DFMiddleware
from fastapi_df.models import Base, User
from fastapi_df.rate_limit.backends import InMemoryBackend
from fastapi_df.rate_limit.middleware import RateLimitMiddleware
from fastapi_df.rbac.dependencies import require_admin, require_permission, require_role

__version__ = "0.1.0"
__all__ = ["DreamFactory", "IdentityPassthrough"]


class DreamFactory:
    """One-call setup for DreamFactory-grade auth, RBAC, and rate limiting.

    Args:
        app:
            Your FastAPI application instance.
        db_url:
            Async SQLAlchemy database URL.
            Examples:

            - ``"sqlite+aiosqlite:///./df.db"``            (development)
            - ``"postgresql+asyncpg://user:pw@host/db"``   (production)

        secret_key:
            Secret used to sign JWT tokens.  **Change this in production.**
        jwt_algorithm:
            JWT signing algorithm.  Default ``"HS256"``.
        jwt_ttl_minutes:
            JWT access token lifetime in minutes.  Default ``60``.
        enable_api_keys:
            Accept ``X-API-Key`` header / ``api_key`` query param.
            Default ``True``.
        rate_limit_backend:
            Custom rate-limit backend.  Default: ``InMemoryBackend()``
            (use ``RedisBackend`` for multi-process deployments).
        default_rate_limit:
            Global requests-per-window fallback.  ``None`` = no limit.
        default_rate_period:
            Global rate-limit window in seconds.  Default ``60``.
        admin_prefix:
            URL prefix for the built-in admin router.  Default ``"/df"``.
        mount_admin:
            Whether to mount the admin router.  Default ``True``.
        exclude_paths:
            Path prefixes that bypass auth and rate limiting entirely.
            Docs paths (``/docs``, ``/openapi.json``, ``/redoc``) are
            always excluded.
        create_tables:
            Automatically create database tables on startup.  Default ``True``.
        first_admin_username:
            Create this admin user on first startup if the users table is
            empty.  Requires ``first_admin_password`` and ``first_admin_email``.
        first_admin_password:
            Password for the bootstrap admin user.
        first_admin_email:
            Email for the bootstrap admin user.
    """

    def __init__(
        self,
        app: FastAPI,
        db_url: str = "sqlite+aiosqlite:///./df.db",
        secret_key: str = "change-me-please",
        jwt_algorithm: str = "HS256",
        jwt_ttl_minutes: int = 60,
        enable_api_keys: bool = True,
        rate_limit_backend=None,
        default_rate_limit: Optional[int] = None,
        default_rate_period: int = 60,
        admin_prefix: str = "/df",
        mount_admin: bool = True,
        exclude_paths: Sequence[str] = (),
        create_tables: bool = True,
        first_admin_username: Optional[str] = None,
        first_admin_password: Optional[str] = None,
        first_admin_email: Optional[str] = None,
    ) -> None:
        self._app = app

        # ── database ──────────────────────────────────────────────────────────
        engine_kwargs: dict = {"echo": False}
        if db_url.startswith("sqlite"):
            engine_kwargs["connect_args"] = {"check_same_thread": False}

        self._engine = create_async_engine(db_url, **engine_kwargs)
        self._session_factory = async_sessionmaker(
            self._engine, expire_on_commit=False, class_=AsyncSession
        )

        # ── auth backends ─────────────────────────────────────────────────────
        self._jwt = JWTBackend(
            secret_key=secret_key,
            algorithm=jwt_algorithm,
            ttl_minutes=jwt_ttl_minutes,
        )
        self._api_key_backend: Optional[APIKeyBackend] = (
            APIKeyBackend() if enable_api_keys else None
        )
        self._backends = [self._jwt]
        if self._api_key_backend:
            self._backends.append(self._api_key_backend)

        # ── rate limiting ─────────────────────────────────────────────────────
        self._rate_backend = rate_limit_backend or InMemoryBackend()

        # ── excluded paths ────────────────────────────────────────────────────
        _always_excluded = ["/docs", "/openapi.json", "/redoc", f"{admin_prefix}/auth"]
        self._exclude = list(_always_excluded) + list(exclude_paths)

        # ── bootstrap config ──────────────────────────────────────────────────
        self._create_tables = create_tables
        self._first_admin = (
            (first_admin_username, first_admin_password, first_admin_email)
            if first_admin_username and first_admin_password and first_admin_email
            else None
        )

        # ── wire up ───────────────────────────────────────────────────────────
        self._setup_middleware(default_rate_limit, default_rate_period)
        self._setup_lifespan(app)

        if mount_admin:
            self._mount_admin(admin_prefix)

    # ── middleware ────────────────────────────────────────────────────────────

    def _setup_middleware(self, default_limit: Optional[int], default_period: int) -> None:
        # NOTE: Starlette middleware is applied in reverse order (last added runs first).
        # Rate limiting must see df_user, so it runs AFTER DFMiddleware.
        # We add RateLimitMiddleware first (outer), DFMiddleware second (inner).
        # Starlette reverses this so DFMiddleware runs first, then RateLimitMiddleware.
        self._app.add_middleware(
            RateLimitMiddleware,
            backend=self._rate_backend,
            get_session=self._get_session_ctx,
            default_limit=default_limit,
            default_period=default_period,
            exclude_paths=self._exclude,
        )
        self._app.add_middleware(
            DFMiddleware,
            session_factory=self._get_session_ctx,
            backends=self._backends,
            exclude_paths=self._exclude,
        )

    # ── lifespan ──────────────────────────────────────────────────────────────

    def _setup_lifespan(self, app: FastAPI) -> None:
        original_lifespan = app.router.lifespan_context

        @asynccontextmanager
        async def _lifespan(a: FastAPI):
            await self._startup()
            if original_lifespan:
                async with original_lifespan(a):
                    yield
            else:
                yield
            await self._shutdown()

        app.router.lifespan_context = _lifespan

    async def _startup(self) -> None:
        if self._create_tables:
            async with self._engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)

        if self._first_admin:
            await self._bootstrap_admin(*self._first_admin)

    async def _shutdown(self) -> None:
        await self._engine.dispose()

    async def _bootstrap_admin(
        self, username: str, password: str, email: str
    ) -> None:
        """Create the first admin user if the users table is empty."""
        from sqlalchemy import select as _select

        from fastapi_df.auth.backends import hash_password
        from fastapi_df.models import User as _User

        async with self._session_factory() as session:
            result = await session.execute(_select(_User).limit(1))
            if result.scalar_one_or_none() is not None:
                return  # already bootstrapped

            admin = _User(
                username=username,
                email=email,
                password_hash=hash_password(password),
                is_admin=True,
            )
            session.add(admin)
            await session.commit()
            print(f"[fastapi-df] Bootstrap admin created: {username!r}")

    # ── session helper ────────────────────────────────────────────────────────

    @asynccontextmanager
    async def _get_session_ctx(self):
        async with self._session_factory() as session:
            yield session

    # ── public dependency factories ───────────────────────────────────────────

    @property
    def require_auth(self):
        """FastAPI dependency: returns the authenticated ``User`` or raises 401."""
        return require_auth

    def require_permission(self, *permissions: str, require_all: bool = False):
        """FastAPI dependency factory: check one or more permissions.

        Usage::

            @app.get("/reports")
            async def reports(user=Depends(df.require_permission("reports.read"))):
                ...
        """
        return require_permission(*permissions, require_all=require_all)

    def require_role(self, *roles: str, require_all: bool = False):
        """FastAPI dependency factory: check one or more roles.

        Usage::

            @app.get("/admin")
            async def admin_page(user=Depends(df.require_role("admin"))):
                ...
        """
        return require_role(*roles, require_all=require_all)

    def require_admin(self):
        """FastAPI dependency: user must be a super-admin.

        Usage::

            @app.delete("/users/{id}")
            async def delete(id: int, user=Depends(df.require_admin())):
                ...
        """
        return require_admin()

    def current_user(self, optional: bool = False):
        """FastAPI dependency: return authenticated user or None.

        Args:
            optional: If ``True`` return ``None`` for unauthenticated requests
                      instead of raising 401.
        """
        return get_current_user(optional=optional)

    # ── admin router ──────────────────────────────────────────────────────────

    def _mount_admin(self, prefix: str) -> None:
        from fastapi_df.admin_router import build_admin_router

        router = build_admin_router(jwt_backend=self._jwt, prefix=prefix)
        self._app.include_router(router)

    # ── JWT helpers (for advanced use) ────────────────────────────────────────

    def create_token(self, user: User, extra_claims: Optional[dict] = None) -> str:
        """Manually create a JWT for *user*."""
        return self._jwt.create_access_token(user, extra_claims)

    def decode_token(self, token: str) -> dict:
        """Decode and validate a JWT; raises HTTPException on failure."""
        return self._jwt.decode_token(token)

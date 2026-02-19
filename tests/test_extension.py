"""
Tests for the DreamFactory FastAPI extension.

Covers JWT auth, RBAC enforcement, rate limiting, and identity pass-through.
"""

from __future__ import annotations

import asyncio
import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from dreamfactory_fastapi import (
    DreamFactoryConfig,
    DreamFactoryFastAPI,
    create_app,
)
from dreamfactory_fastapi.auth.jwt import JWTManager
from dreamfactory_fastapi.auth.models import App, User
from dreamfactory_fastapi.config import JWTConfig, RateLimitConfig
from dreamfactory_fastapi.identity.passthrough import IdentityPassThrough
from dreamfactory_fastapi.rate_limiting.backends import InMemoryBackend
from dreamfactory_fastapi.rbac.enforcement import RBACEnforcer
from dreamfactory_fastapi.rbac.models import Role, RoleServiceAccess
from dreamfactory_fastapi.rate_limiting.models import LimitType, RateLimitRule
from dreamfactory_fastapi.routes import _hash_password


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def config():
    cfg = DreamFactoryConfig()
    cfg.jwt.secret = "test-secret"
    cfg.database.url = "sqlite+aiosqlite:///:memory:"
    cfg.rate_limit.enabled = True
    cfg.rate_limit.default_limit = 0  # No default limit
    cfg.rbac.enabled = True
    return cfg


@pytest.fixture
def jwt_manager(config):
    return JWTManager(config.jwt)


@pytest_asyncio.fixture
async def app(config):
    application = create_app(config=config)
    # Manually run startup
    df: DreamFactoryFastAPI = application.state.dreamfactory
    await df.startup()

    # Seed test data
    await _seed_test_data(df, config)

    yield application

    await df.shutdown()


@pytest_asyncio.fixture
async def client(app):
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        yield c


async def _seed_test_data(df: DreamFactoryFastAPI, config: DreamFactoryConfig):
    """Seed roles, users, and access rules for testing."""
    async with df.database.session() as session:
        # Roles
        admin_role = Role(name="admin", description="Full access")
        editor_role = Role(name="editor", description="Content access")
        viewer_role = Role(name="viewer", description="Read-only")
        session.add_all([admin_role, editor_role, viewer_role])
        await session.flush()

        # Service access rules
        session.add(RoleServiceAccess(role_id=admin_role.id, service="*", verbs="*"))
        session.add(RoleServiceAccess(role_id=editor_role.id, service="db", verbs="GET,POST,PUT"))
        session.add(RoleServiceAccess(role_id=editor_role.id, service="system", verbs="GET"))
        session.add(RoleServiceAccess(role_id=viewer_role.id, service="db", verbs="GET"))
        await session.flush()

        # Users
        session.add(User(
            email="admin@test.com", username="admin", name="Admin",
            password_hash=_hash_password("admin123", config.jwt.secret),
            is_admin=True, is_active=True, confirmed=True, role_id=admin_role.id,
        ))
        session.add(User(
            email="editor@test.com", username="editor", name="Editor",
            password_hash=_hash_password("editor123", config.jwt.secret),
            is_admin=False, is_active=True, confirmed=True, role_id=editor_role.id,
        ))
        session.add(User(
            email="viewer@test.com", username="viewer", name="Viewer",
            password_hash=_hash_password("viewer123", config.jwt.secret),
            is_admin=False, is_active=True, confirmed=True, role_id=viewer_role.id,
        ))
        await session.flush()

        # Apps
        session.add(App(name="test-app", api_key="test-api-key-001", role_id=editor_role.id))
        await session.flush()

        # Rate limit rule: viewer role gets 5 requests per 60s
        session.add(RateLimitRule(
            name="Viewer limit", limit_type=LimitType.ROLE,
            role_id=viewer_role.id, max_requests=5, period_seconds=60,
        ))


# ---------------------------------------------------------------------------
# JWT Tests
# ---------------------------------------------------------------------------

class TestJWT:
    def test_create_and_decode_token(self, jwt_manager):
        claims = {"user_id": 1, "email": "test@test.com", "is_admin": False, "role_id": 1}
        token = jwt_manager.create_token(claims)
        decoded = jwt_manager.decode_token(token)
        assert decoded["user_id"] == 1
        assert decoded["email"] == "test@test.com"

    def test_token_pair(self, jwt_manager):
        claims = {"user_id": 1, "email": "test@test.com", "is_admin": False, "role_id": 1}
        pair = jwt_manager.create_token_pair(claims)
        assert "access_token" in pair
        assert "refresh_token" in pair
        assert pair["token_type"] == "bearer"

    def test_blacklist(self, jwt_manager):
        claims = {"user_id": 1, "email": "test@test.com", "is_admin": False, "role_id": 1}
        token = jwt_manager.create_token(claims)
        jwt_manager.blacklist_token(token)
        with pytest.raises(Exception):
            jwt_manager.decode_token(token)

    def test_expired_token(self, config):
        config.jwt.ttl_minutes = -1  # Already expired
        mgr = JWTManager(config.jwt)
        claims = {"user_id": 1, "email": "test@test.com", "is_admin": False, "role_id": 1}
        token = mgr.create_token(claims)
        with pytest.raises(Exception):
            mgr.decode_token(token)


# ---------------------------------------------------------------------------
# Auth Endpoint Tests
# ---------------------------------------------------------------------------

class TestAuthEndpoints:
    @pytest.mark.asyncio
    async def test_login_success(self, client):
        resp = await client.post("/api/v2/auth/login", json={
            "email": "admin@test.com", "password": "admin123"
        })
        assert resp.status_code == 200
        data = resp.json()
        assert "access_token" in data
        assert "refresh_token" in data

    @pytest.mark.asyncio
    async def test_login_invalid_credentials(self, client):
        resp = await client.post("/api/v2/auth/login", json={
            "email": "admin@test.com", "password": "wrong"
        })
        assert resp.status_code == 401

    @pytest.mark.asyncio
    async def test_profile_requires_auth(self, client):
        resp = await client.get("/api/v2/auth/profile")
        assert resp.status_code == 401

    @pytest.mark.asyncio
    async def test_profile_with_token(self, client):
        # Login first
        login_resp = await client.post("/api/v2/auth/login", json={
            "email": "editor@test.com", "password": "editor123"
        })
        token = login_resp.json()["access_token"]

        resp = await client.get("/api/v2/auth/profile", headers={
            "Authorization": f"Bearer {token}"
        })
        assert resp.status_code == 200
        assert resp.json()["email"] == "editor@test.com"

    @pytest.mark.asyncio
    async def test_register_new_user(self, client):
        resp = await client.post("/api/v2/auth/register", json={
            "email": "newuser@test.com", "password": "newpass123", "name": "New User"
        })
        assert resp.status_code == 200
        assert resp.json()["email"] == "newuser@test.com"

    @pytest.mark.asyncio
    async def test_register_duplicate_email(self, client):
        resp = await client.post("/api/v2/auth/register", json={
            "email": "admin@test.com", "password": "password123"
        })
        assert resp.status_code == 422

    @pytest.mark.asyncio
    async def test_logout_blacklists_token(self, client):
        # Login
        login_resp = await client.post("/api/v2/auth/login", json={
            "email": "admin@test.com", "password": "admin123"
        })
        token = login_resp.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # Logout
        resp = await client.post("/api/v2/auth/logout", headers=headers)
        assert resp.status_code == 200

        # Token should now be invalid
        resp = await client.get("/api/v2/auth/profile", headers=headers)
        assert resp.status_code == 401

    @pytest.mark.asyncio
    async def test_refresh_token(self, client):
        # Login
        login_resp = await client.post("/api/v2/auth/login", json={
            "email": "admin@test.com", "password": "admin123"
        })
        refresh_token = login_resp.json()["refresh_token"]

        # Refresh
        resp = await client.post("/api/v2/auth/refresh", json={
            "refresh_token": refresh_token
        })
        assert resp.status_code == 200
        assert "access_token" in resp.json()


# ---------------------------------------------------------------------------
# RBAC Tests
# ---------------------------------------------------------------------------

class TestRBAC:
    def test_parse_service_from_path(self):
        enforcer = RBACEnforcer()
        service, component = enforcer.parse_service_from_path("/api/v2/db/_table/contacts/5")
        assert service == "db"
        assert component == "_table/contacts/5"

    def test_parse_service_only(self):
        enforcer = RBACEnforcer()
        service, component = enforcer.parse_service_from_path("/api/v2/files")
        assert service == "files"
        assert component is None

    def test_role_service_access_verb_matching(self):
        access = RoleServiceAccess(service="db", verbs="GET,POST", role_id=1)
        assert access.allows_verb("GET") is True
        assert access.allows_verb("POST") is True
        assert access.allows_verb("DELETE") is False

    def test_role_service_access_wildcard_verb(self):
        access = RoleServiceAccess(service="db", verbs="*", role_id=1)
        assert access.allows_verb("DELETE") is True

    def test_component_wildcard_matching(self):
        access = RoleServiceAccess(service="db", verbs="*", component="_table/*", role_id=1)
        assert access.matches_component("_table/contacts") is True
        assert access.matches_component("_table/contacts/5") is True
        assert access.matches_component("_proc/myproc") is False


# ---------------------------------------------------------------------------
# Rate Limiting Tests
# ---------------------------------------------------------------------------

class TestRateLimiting:
    @pytest.mark.asyncio
    async def test_in_memory_backend(self):
        backend = InMemoryBackend()
        key = "test:limit"

        # Should allow up to 3 requests
        for i in range(3):
            result = await backend.check_and_increment(key, max_requests=3, period_seconds=60)
            assert result.allowed is True

        # 4th request should be denied
        result = await backend.check_and_increment(key, max_requests=3, period_seconds=60)
        assert result.allowed is False
        assert result.remaining == 0
        assert result.retry_after is not None

    @pytest.mark.asyncio
    async def test_reset_counter(self):
        backend = InMemoryBackend()
        key = "test:reset"

        await backend.check_and_increment(key, 1, 60)
        result = await backend.check_and_increment(key, 1, 60)
        assert result.allowed is False

        await backend.reset(key)
        result = await backend.check_and_increment(key, 1, 60)
        assert result.allowed is True


# ---------------------------------------------------------------------------
# Identity Pass-Through Tests
# ---------------------------------------------------------------------------

class TestIdentityPassThrough:
    def test_build_headers(self):
        from dreamfactory_fastapi.identity.passthrough import IdentityContext
        ctx = IdentityContext(
            user_id=42,
            email="user@example.com",
            role_name="editor",
            is_admin=False,
        )
        headers = ctx.to_headers()
        assert headers["X-DreamFactory-User-Id"] == "42"
        assert headers["X-DreamFactory-Email"] == "user@example.com"
        assert headers["X-DreamFactory-Role"] == "editor"
        assert "X-DreamFactory-Admin" not in headers  # Not admin

    def test_admin_flag_included(self):
        from dreamfactory_fastapi.identity.passthrough import IdentityContext
        ctx = IdentityContext(user_id=1, is_admin=True)
        headers = ctx.to_headers()
        assert headers["X-DreamFactory-Admin"] == "true"

    def test_custom_claims_forwarded(self):
        from dreamfactory_fastapi.identity.passthrough import IdentityContext
        ctx = IdentityContext(
            user_id=1,
            custom_claims={"department": "engineering", "team_id": "42"},
        )
        headers = ctx.to_headers()
        assert "X-DreamFactory-Department" in headers
        assert "X-DreamFactory-Team-Id" in headers

    def test_passthrough_builder(self):
        from unittest.mock import MagicMock
        pt = IdentityPassThrough()

        user = MagicMock()
        user.id = 10
        user.email = "test@test.com"
        user.username = "tester"
        user.name = "Test User"
        user.role_id = 2
        user.is_admin = False
        user.role = MagicMock()
        user.role.name = "editor"

        ctx = pt.build_context(
            user=user,
            token_payload={"user_id": 10, "email": "test@test.com", "is_admin": False, "role_id": 2, "custom_field": "value"},
            request_headers={"X-Forwarded-For": "10.0.0.1"},
        )

        assert ctx.user_id == 10
        assert ctx.email == "test@test.com"
        assert ctx.role_name == "editor"
        assert ctx.custom_claims.get("custom_field") == "value"
        assert ctx.forwarded_headers.get("X-Forwarded-For") == "10.0.0.1"

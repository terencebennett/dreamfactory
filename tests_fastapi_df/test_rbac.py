"""Tests for RBAC: roles, permissions, dependency guards."""
from __future__ import annotations

import pytest
from fastapi import Depends
from fastapi_df.models import _permission_matches


pytestmark = pytest.mark.asyncio


class TestPermissionMatching:
    """Unit tests for the wildcard permission engine."""

    def test_exact_match(self):
        assert _permission_matches("users.read", "users.read")

    def test_wildcard_all(self):
        assert _permission_matches("*", "anything.at.all")

    def test_wildcard_service(self):
        assert _permission_matches("users.*", "users.read")
        assert _permission_matches("users.*", "users.write")
        assert not _permission_matches("users.*", "reports.read")

    def test_no_match(self):
        assert not _permission_matches("users.read", "users.write")

    def test_multi_segment_wildcard(self):
        assert _permission_matches("db.users.*", "db.users.read")
        assert not _permission_matches("db.users.*", "db.reports.read")


class TestAdminEndpoints:
    """Integration tests for admin role/permission management."""

    async def test_create_role(self, client, auth_headers):
        resp = await client.post(
            "/df/admin/roles",
            json={"name": "editor", "description": "Content editor", "permissions": ["posts.write", "posts.read"]},
            headers=auth_headers,
        )
        assert resp.status_code == 201
        data = resp.json()
        assert data["name"] == "editor"
        assert set(data["permissions"]) == {"posts.write", "posts.read"}

    async def test_create_duplicate_role(self, client, auth_headers):
        await client.post(
            "/df/admin/roles",
            json={"name": "unique-role", "permissions": []},
            headers=auth_headers,
        )
        resp = await client.post(
            "/df/admin/roles",
            json={"name": "unique-role", "permissions": []},
            headers=auth_headers,
        )
        assert resp.status_code == 409

    async def test_assign_role_to_user(self, client, auth_headers):
        # Create role
        await client.post(
            "/df/admin/roles",
            json={"name": "reporter", "permissions": ["reports.read"]},
            headers=auth_headers,
        )
        # Create user
        resp = await client.post(
            "/df/admin/users",
            json={"username": "dave", "email": "dave@example.com", "password": "DavePass1!", "roles": ["reporter"]},
            headers=auth_headers,
        )
        assert resp.status_code == 201
        data = resp.json()
        assert "reporter" in data["roles"]

    async def test_update_role_permissions(self, client, auth_headers):
        await client.post(
            "/df/admin/roles",
            json={"name": "viewer", "permissions": ["posts.read"]},
            headers=auth_headers,
        )
        # Fetch role id
        roles_resp = await client.get("/df/admin/roles", headers=auth_headers)
        role = next(r for r in roles_resp.json() if r["name"] == "viewer")

        resp = await client.patch(
            f"/df/admin/roles/{role['id']}",
            json={"permissions": ["posts.read", "comments.read"]},
            headers=auth_headers,
        )
        assert resp.status_code == 200
        assert set(resp.json()["permissions"]) == {"posts.read", "comments.read"}

    async def test_non_admin_cannot_access_admin_endpoints(self, client):
        # Register a regular user
        await client.post(
            "/df/auth/register",
            json={"username": "regular", "email": "regular@example.com", "password": "RegularPass1!"},
        )
        token_resp = await client.post(
            "/df/auth/login",
            json={"username": "regular", "password": "RegularPass1!"},
        )
        token = token_resp.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        resp = await client.get("/df/admin/users", headers=headers)
        assert resp.status_code == 403

    async def test_require_permission_dependency(self, client, auth_headers, app_and_df):
        fapp, df = app_and_df

        @fapp.get("/test/perm")
        async def perm_route(user=Depends(df.require_permission("special.access"))):
            return {"ok": True, "user": user.username}

        from httpx import ASGITransport, AsyncClient
        transport = ASGITransport(app=fapp)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            # Admin bypasses permission checks
            resp = await c.get("/test/perm", headers=auth_headers)
            assert resp.status_code == 200

    async def test_require_role_dependency(self, client, auth_headers, app_and_df):
        fapp, df = app_and_df

        @fapp.get("/test/role")
        async def role_route(user=Depends(df.require_role("superuser"))):
            return {"ok": True}

        from httpx import ASGITransport, AsyncClient
        transport = ASGITransport(app=fapp)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            # Admin bypasses role checks
            resp = await c.get("/test/role", headers=auth_headers)
            assert resp.status_code == 200

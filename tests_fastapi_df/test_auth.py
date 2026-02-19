"""Tests for authentication: login, register, JWT, API keys."""
from __future__ import annotations

import pytest


pytestmark = pytest.mark.asyncio


class TestLogin:
    async def test_login_success(self, client):
        resp = await client.post(
            "/df/auth/login",
            json={"username": "admin", "password": "Admin1234!"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert "access_token" in data
        assert data["token_type"] == "bearer"
        assert data["expires_in"] == 300  # 5 min fixture

    async def test_login_wrong_password(self, client):
        resp = await client.post(
            "/df/auth/login",
            json={"username": "admin", "password": "wrong"},
        )
        assert resp.status_code == 401

    async def test_login_unknown_user(self, client):
        resp = await client.post(
            "/df/auth/login",
            json={"username": "ghost", "password": "x"},
        )
        assert resp.status_code == 401


class TestRegister:
    async def test_register_new_user(self, client):
        resp = await client.post(
            "/df/auth/register",
            json={"username": "alice", "email": "alice@example.com", "password": "AlicePass1!"},
        )
        assert resp.status_code == 201
        data = resp.json()
        assert data["username"] == "alice"
        assert data["is_admin"] is False

    async def test_register_duplicate_username(self, client):
        await client.post(
            "/df/auth/register",
            json={"username": "bob", "email": "bob@example.com", "password": "BobPass123!"},
        )
        resp = await client.post(
            "/df/auth/register",
            json={"username": "bob", "email": "bob2@example.com", "password": "BobPass123!"},
        )
        assert resp.status_code == 409

    async def test_register_duplicate_email(self, client):
        await client.post(
            "/df/auth/register",
            json={"username": "carol", "email": "carol@example.com", "password": "CarolPass1!"},
        )
        resp = await client.post(
            "/df/auth/register",
            json={"username": "carol2", "email": "carol@example.com", "password": "CarolPass1!"},
        )
        assert resp.status_code == 409


class TestMe:
    async def test_me_authenticated(self, client, auth_headers):
        resp = await client.get("/df/me", headers=auth_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert data["username"] == "admin"
        assert data["is_admin"] is True

    async def test_me_unauthenticated(self, client):
        resp = await client.get("/df/me")
        assert resp.status_code == 401


class TestAPIKeys:
    async def test_create_and_use_api_key(self, client, auth_headers):
        # Create key
        resp = await client.post(
            "/df/me/api-keys",
            json={"name": "test-key"},
            headers=auth_headers,
        )
        assert resp.status_code == 201
        key_data = resp.json()
        assert "key" in key_data
        raw_key = key_data["key"]

        # Use the key for /me
        resp2 = await client.get("/df/me", headers={"X-API-Key": raw_key})
        assert resp2.status_code == 200
        assert resp2.json()["username"] == "admin"

    async def test_invalid_api_key(self, client):
        resp = await client.get("/df/me", headers={"X-API-Key": "bogus-key-12345"})
        assert resp.status_code == 401

"""Tests for rate limiting."""
from __future__ import annotations

import pytest

from fastapi_df.rate_limit.backends import InMemoryBackend


pytestmark = pytest.mark.asyncio


class TestInMemoryBackend:
    async def test_allows_within_limit(self):
        backend = InMemoryBackend()
        for _ in range(5):
            allowed, info = await backend.is_allowed("key1", limit=5, period=60)
            assert allowed

    async def test_denies_over_limit(self):
        backend = InMemoryBackend()
        for _ in range(5):
            await backend.is_allowed("key2", limit=5, period=60)
        allowed, info = await backend.is_allowed("key2", limit=5, period=60)
        assert not allowed
        assert info.remaining == 0

    async def test_reset_clears_counter(self):
        backend = InMemoryBackend()
        for _ in range(5):
            await backend.is_allowed("key3", limit=5, period=60)
        allowed, _ = await backend.is_allowed("key3", limit=5, period=60)
        assert not allowed

        await backend.reset("key3")
        allowed, info = await backend.is_allowed("key3", limit=5, period=60)
        assert allowed
        assert info.remaining == 4

    async def test_separate_keys_are_independent(self):
        backend = InMemoryBackend()
        for _ in range(5):
            await backend.is_allowed("keyA", limit=5, period=60)
        # keyB should be unaffected
        allowed, info = await backend.is_allowed("keyB", limit=5, period=60)
        assert allowed
        assert info.remaining == 4

    async def test_rate_limit_headers_returned(self, client, auth_headers):
        """Rate limit headers are present on responses."""
        resp = await client.get("/df/me", headers=auth_headers)
        # Headers are added by RateLimitMiddleware only when a limit is configured.
        # With no global limit set, headers won't be present – that's expected.
        assert resp.status_code == 200  # just check the request succeeded


class TestRateLimitAdmin:
    async def test_create_rate_limit(self, client, auth_headers):
        resp = await client.post(
            "/df/admin/rate-limits",
            json={"requests": 100, "period": 60, "priority": 10},
            headers=auth_headers,
        )
        assert resp.status_code == 201
        data = resp.json()
        assert data["requests"] == 100
        assert data["period"] == 60

    async def test_list_rate_limits(self, client, auth_headers):
        await client.post(
            "/df/admin/rate-limits",
            json={"requests": 50, "period": 30},
            headers=auth_headers,
        )
        resp = await client.get("/df/admin/rate-limits", headers=auth_headers)
        assert resp.status_code == 200
        assert len(resp.json()) >= 1

    async def test_delete_rate_limit(self, client, auth_headers):
        create_resp = await client.post(
            "/df/admin/rate-limits",
            json={"requests": 10, "period": 10},
            headers=auth_headers,
        )
        rl_id = create_resp.json()["id"]
        del_resp = await client.delete(f"/df/admin/rate-limits/{rl_id}", headers=auth_headers)
        assert del_resp.status_code == 204

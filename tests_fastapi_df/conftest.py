"""
Shared pytest fixtures for fastapi-df tests.
"""
from __future__ import annotations

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from fastapi_df import DreamFactory
from fastapi_df.models import Base


# ---------------------------------------------------------------------------
# In-memory SQLite engine / session
# ---------------------------------------------------------------------------

TEST_DB_URL = "sqlite+aiosqlite:///:memory:"


@pytest_asyncio.fixture()
async def engine():
    eng = create_async_engine(TEST_DB_URL, connect_args={"check_same_thread": False})
    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield eng
    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await eng.dispose()


@pytest_asyncio.fixture()
async def session(engine):
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    async with factory() as s:
        yield s


# ---------------------------------------------------------------------------
# Full app with DreamFactory wired up
# ---------------------------------------------------------------------------

@pytest_asyncio.fixture()
async def app_and_df():
    """Return (FastAPI app, DreamFactory instance) with bootstrap admin."""
    fapp = FastAPI()
    df = DreamFactory(
        fapp,
        db_url=TEST_DB_URL,
        secret_key="test-secret-do-not-use",
        jwt_ttl_minutes=5,
        first_admin_username="admin",
        first_admin_password="Admin1234!",
        first_admin_email="admin@example.com",
    )
    # Trigger startup manually (lifespan context)
    async with fapp.router.lifespan_context(fapp):
        yield fapp, df


@pytest_asyncio.fixture()
async def client(app_and_df):
    fapp, df = app_and_df
    transport = ASGITransport(app=fapp)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        yield c


@pytest_asyncio.fixture()
async def admin_token(client):
    """JWT for the bootstrap admin user."""
    resp = await client.post(
        "/df/auth/login",
        json={"username": "admin", "password": "Admin1234!"},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


@pytest_asyncio.fixture()
def auth_headers(admin_token):
    return {"Authorization": f"Bearer {admin_token}"}

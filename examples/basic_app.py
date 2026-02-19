"""
DreamFactory FastAPI Extension - Example Application

Demonstrates all key capabilities:
1. JWT + API key authentication
2. Universal RBAC with role-service access rules
3. Hierarchical rate limiting
4. Identity pass-through for downstream services

Run with:
    pip install -e ".[dev]"
    python examples/basic_app.py

Then visit http://localhost:8000/docs for the interactive API docs.
"""

import asyncio

from fastapi import Depends, Request
from sqlalchemy import select

from dreamfactory_fastapi import (
    DreamFactoryConfig,
    DreamFactoryFastAPI,
    IdentityContext,
    create_app,
    get_current_user,
    require_admin,
    require_api_key,
)
from dreamfactory_fastapi.auth.models import App, User
from dreamfactory_fastapi.rbac import require_role, require_service_access
from dreamfactory_fastapi.rbac.models import Role, RoleServiceAccess
from dreamfactory_fastapi.rate_limiting.models import LimitType, RateLimitRule
from dreamfactory_fastapi.routes import _hash_password

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

config = DreamFactoryConfig(
    app_name="DreamFactory FastAPI Demo",
    api_prefix="/api/v2",
    debug=True,
)
config.jwt.secret = "demo-secret-change-in-production"
config.rate_limit.default_limit = 100
config.rate_limit.default_period_minutes = 1

# Create the app with all DreamFactory capabilities enabled
app = create_app(config=config)


# ---------------------------------------------------------------------------
# Seed data on startup
# ---------------------------------------------------------------------------

@app.on_event("startup")
async def seed_demo_data():
    """Seed roles, users, apps, and rate limits for demonstration."""
    df: DreamFactoryFastAPI = app.state.dreamfactory

    async with df.database.session() as session:
        # Check if already seeded
        result = await session.execute(select(Role).limit(1))
        if result.scalar_one_or_none():
            return

        # --- Roles ---
        admin_role = Role(name="admin", description="Full system access")
        editor_role = Role(name="editor", description="Read/write access to content services")
        viewer_role = Role(name="viewer", description="Read-only access")

        session.add_all([admin_role, editor_role, viewer_role])
        await session.flush()

        # --- Role-Service Access Rules ---
        # Admin: full access to everything
        session.add(RoleServiceAccess(
            role_id=admin_role.id, service="*", verbs="*",
        ))

        # Editor: full CRUD on "db" and "files", read-only on "system"
        session.add_all([
            RoleServiceAccess(role_id=editor_role.id, service="db", verbs="GET,POST,PUT,PATCH,DELETE"),
            RoleServiceAccess(role_id=editor_role.id, service="files", verbs="GET,POST,PUT,DELETE"),
            RoleServiceAccess(role_id=editor_role.id, service="system", verbs="GET"),
        ])

        # Viewer: read-only on "db" and "files"
        session.add_all([
            RoleServiceAccess(role_id=viewer_role.id, service="db", verbs="GET"),
            RoleServiceAccess(role_id=viewer_role.id, service="files", verbs="GET"),
        ])

        # --- Users ---
        admin_user = User(
            email="admin@example.com",
            username="admin",
            name="System Admin",
            password_hash=_hash_password("admin123", config.jwt.secret),
            is_admin=True,
            is_active=True,
            confirmed=True,
            role_id=admin_role.id,
        )
        editor_user = User(
            email="editor@example.com",
            username="editor",
            name="Content Editor",
            password_hash=_hash_password("editor123", config.jwt.secret),
            is_admin=False,
            is_active=True,
            confirmed=True,
            role_id=editor_role.id,
        )
        viewer_user = User(
            email="viewer@example.com",
            username="viewer",
            name="Read-Only Viewer",
            password_hash=_hash_password("viewer123", config.jwt.secret),
            is_admin=False,
            is_active=True,
            confirmed=True,
            role_id=viewer_role.id,
        )
        session.add_all([admin_user, editor_user, viewer_user])
        await session.flush()

        # --- Apps with API Keys ---
        session.add_all([
            App(name="admin-app", api_key="admin-api-key-demo-00001", role_id=admin_role.id),
            App(name="public-app", api_key="public-api-key-demo-00002", role_id=viewer_role.id),
        ])

        # --- Rate Limit Rules ---
        session.add_all([
            RateLimitRule(
                name="Global limit",
                limit_type=LimitType.GLOBAL,
                max_requests=1000,
                period_seconds=60,
            ),
            RateLimitRule(
                name="Viewer role limit",
                limit_type=LimitType.ROLE,
                role_id=viewer_role.id,
                max_requests=50,
                period_seconds=60,
            ),
            RateLimitRule(
                name="DB service limit",
                limit_type=LimitType.SERVICE,
                service="db",
                max_requests=200,
                period_seconds=60,
            ),
        ])

    print("Demo data seeded successfully!")
    print("  Admin:  admin@example.com / admin123")
    print("  Editor: editor@example.com / editor123")
    print("  Viewer: viewer@example.com / viewer123")


# ---------------------------------------------------------------------------
# Example service endpoints
# ---------------------------------------------------------------------------

@app.get(f"{config.api_prefix}/db/_table/contacts")
async def list_contacts(user=Depends(get_current_user)):
    """Example: List contacts (requires 'db' service read access)."""
    return {
        "resource": [
            {"id": 1, "name": "Alice Johnson", "email": "alice@example.com"},
            {"id": 2, "name": "Bob Smith", "email": "bob@example.com"},
        ]
    }


@app.post(f"{config.api_prefix}/db/_table/contacts")
async def create_contact(request: Request, user=Depends(get_current_user)):
    """Example: Create a contact (requires 'db' service write access)."""
    body = await request.json()
    return {"resource": [{"id": 3, **body}]}


@app.get(f"{config.api_prefix}/files")
async def list_files(user=Depends(get_current_user)):
    """Example: List files (requires 'files' service read access)."""
    return {
        "resource": [
            {"name": "report.pdf", "size": 1024000},
            {"name": "photo.jpg", "size": 2048000},
        ]
    }


@app.get(f"{config.api_prefix}/system/info")
async def system_info(user=Depends(require_admin)):
    """Example: System info (admin only)."""
    return {
        "platform": "DreamFactory FastAPI",
        "version": "1.0.0",
        "features": ["auth", "rbac", "rate_limiting", "identity_passthrough"],
    }


# --- Identity pass-through example ---

@app.get(f"{config.api_prefix}/proxy/downstream")
async def proxy_downstream(request: Request, user=Depends(get_current_user)):
    """Example: Shows how identity context would be forwarded to a downstream service.

    In a real scenario, you'd use these headers when making httpx calls
    to backend microservices.
    """
    identity: IdentityContext = getattr(request.state, "identity", None)
    if identity is None:
        return {"message": "No identity context available"}

    return {
        "message": "These headers would be forwarded to downstream services",
        "identity_headers": identity.to_headers(),
        "user_info": {
            "user_id": identity.user_id,
            "email": identity.email,
            "role": identity.role_name,
            "is_admin": identity.is_admin,
        },
    }


# --- Role-based dependency examples ---

@app.get(f"{config.api_prefix}/admin/dashboard")
async def admin_dashboard(user=Depends(require_admin)):
    """Only accessible to admin users."""
    return {"message": "Welcome to the admin dashboard", "user": user.email}


@app.get(f"{config.api_prefix}/editor/workspace")
async def editor_workspace(user=Depends(require_role("editor", "admin"))):
    """Accessible to editors and admins."""
    return {"message": "Welcome to the editor workspace", "user": user.email}


# --- API key example ---

@app.get(f"{config.api_prefix}/public/status")
async def public_status(app_obj=Depends(require_api_key)):
    """Accessible with a valid API key (no JWT required)."""
    return {
        "status": "ok",
        "app": app_obj.name,
        "message": "Authenticated via API key",
    }


# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)

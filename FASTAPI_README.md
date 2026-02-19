# fastapi-df

DreamFactory-grade **RBAC**, **rate limiting**, and **auth** for FastAPI — in one call.

```python
from fastapi import FastAPI, Depends
from fastapi_df import DreamFactory

app = FastAPI()
df = DreamFactory(app, secret_key="change-me")

@app.get("/private")
async def private(user=Depends(df.require_auth)):
    return {"hello": user.username}

@app.delete("/users/{id}")
async def delete_user(id: int, user=Depends(df.require_permission("users.delete"))):
    ...
```

That's it. You now have:

- **JWT + API key authentication** with automatic middleware
- **Role-based access control** (wildcard permissions: `users.*`, `*`)
- **Rate limiting** (per-user, per-role, per-endpoint; in-memory or Redis)
- **Identity pass-through** for downstream microservice calls
- **Built-in admin REST API** to manage users, roles, and limits at `/df/*`
- **Auto-generated OpenAPI docs** for all of the above

---

## Install

```bash
pip install fastapi-df

# For Redis-backed rate limiting:
pip install "fastapi-df[redis]"

# For PostgreSQL:
pip install "fastapi-df[postgres]"
```

---

## Setup

```python
from fastapi import FastAPI, Depends
from fastapi_df import DreamFactory

app = FastAPI()

df = DreamFactory(
    app,
    # Database (async SQLAlchemy URL)
    db_url="sqlite+aiosqlite:///./df.db",         # dev default
    # db_url="postgresql+asyncpg://user:pw@host/db",  # production

    # JWT signing secret – keep this safe
    secret_key="super-secret-key",
    jwt_ttl_minutes=60,

    # Bootstrap the first admin user on first run
    first_admin_username="admin",
    first_admin_password="changeme123!",
    first_admin_email="admin@example.com",

    # Optional: Redis rate limiter for multi-process deployments
    # rate_limit_backend=RedisBackend(redis_client),
    # default_rate_limit=1000,   # 1000 req/min globally
)
```

---

## Auth

### Login → JWT

```
POST /df/auth/login
{"username": "alice", "password": "…"}

→ {"access_token": "eyJ…", "token_type": "bearer", "expires_in": 3600}
```

### Register

```
POST /df/auth/register
{"username": "alice", "email": "alice@example.com", "password": "…"}
```

### API Keys

Users can create long-lived keys from `/df/me/api-keys`.
Send them via `X-API-Key: <key>` header or `?api_key=<key>` query param.

### Route guards

```python
# Require any valid token / API key
@app.get("/data")
async def data(user=Depends(df.require_auth)):
    ...

# Require a specific permission  (wildcard-aware: "users.*", "*")
@app.delete("/users/{id}")
async def delete(id: int, user=Depends(df.require_permission("users.delete"))):
    ...

# Require a role
@app.get("/reports")
async def reports(user=Depends(df.require_role("analyst"))):
    ...

# Super-admin only
@app.get("/system")
async def system(user=Depends(df.require_admin())):
    ...

# Optional auth (guest-friendly routes)
@app.get("/feed")
async def feed(user=Depends(df.current_user(optional=True))):
    return {"public": True, "personalised": user is not None}
```

---

## RBAC

Permissions follow a dot-notation convention inspired by DreamFactory:

```
<service>.<component>.<verb>    e.g.  db.users.read
<service>.*                     e.g.  db.*           (any action on db)
*                               super-admin wildcard
```

Simpler strings like `"posts.write"` work equally well.

### Manage via API (admin only)

```bash
# Create a permission
curl -X POST /df/admin/permissions \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"name": "reports.read", "description": "Read reports"}'

# Create a role with permissions
curl -X POST /df/admin/roles \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"name": "analyst", "permissions": ["reports.read", "reports.export"]}'

# Assign role to user
curl -X PATCH /df/admin/users/42 \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"roles": ["analyst"]}'
```

---

## Rate Limiting

Rules are resolved in **priority order** (lowest number first).
The first matching rule wins.

```bash
# 100 req/min for the "free" role on /api/v1/*
curl -X POST /df/admin/rate-limits \
  -d '{"role_id": 3, "endpoint": "/api/v1/*", "requests": 100, "period": 60, "priority": 10}'

# 1000 req/min for the "pro" role
curl -X POST /df/admin/rate-limits \
  -d '{"role_id": 4, "requests": 1000, "period": 60, "priority": 20}'
```

Response headers:

```
X-RateLimit-Limit: 100
X-RateLimit-Remaining: 42
X-RateLimit-Reset: 1718000000
Retry-After: 15   # only on 429
```

### Redis backend (production)

```python
import redis.asyncio as aioredis
from fastapi_df.rate_limit import RedisBackend

redis = aioredis.from_url("redis://localhost")

df = DreamFactory(
    app,
    rate_limit_backend=RedisBackend(redis),
    default_rate_limit=500,   # 500 req/60 s globally
)
```

---

## Identity Pass-Through

Forward authenticated user identity to downstream services with HMAC-signed headers.

**Upstream (your FastAPI service):**

```python
import httpx
from fastapi_df.auth.passthrough import IdentityPassthrough

passthrough = IdentityPassthrough(secret="shared-secret")

@app.get("/proxy/data")
async def proxy(user=Depends(df.require_auth)):
    headers = passthrough.build_headers(user)
    async with httpx.AsyncClient() as c:
        resp = await c.get("http://downstream/data", headers=headers)
    return resp.json()
```

**Downstream (any framework):**

```python
passthrough = IdentityPassthrough(secret="shared-secret")

@app.get("/data")
async def data(request: Request):
    identity = passthrough.verify_headers(dict(request.headers))
    # {"user_id": 1, "username": "alice", "roles": ["analyst"], ...}
```

Headers are time-stamped and HMAC-signed, rejected if >30 s old (configurable).

---

## Admin API Reference

All endpoints live under the configured prefix (default `/df`).

| Method | Path | Description | Auth |
|--------|------|-------------|------|
| POST | `/df/auth/login` | Get JWT | — |
| POST | `/df/auth/register` | Register user | — |
| GET | `/df/me` | Current user | ✓ |
| POST | `/df/me/api-keys` | Create own API key | ✓ |
| GET | `/df/admin/users` | List users | admin |
| POST | `/df/admin/users` | Create user | admin |
| GET | `/df/admin/users/{id}` | Get user | admin |
| PATCH | `/df/admin/users/{id}` | Update user / assign roles | admin |
| DELETE | `/df/admin/users/{id}` | Delete user | admin |
| GET | `/df/admin/roles` | List roles | admin |
| POST | `/df/admin/roles` | Create role | admin |
| PATCH | `/df/admin/roles/{id}` | Update role / permissions | admin |
| DELETE | `/df/admin/roles/{id}` | Delete role | admin |
| GET | `/df/admin/permissions` | List permissions | admin |
| POST | `/df/admin/permissions` | Create permission | admin |
| GET | `/df/admin/api-keys` | List API keys | admin |
| POST | `/df/admin/api-keys` | Create API key | admin |
| DELETE | `/df/admin/api-keys/{id}` | Revoke API key | admin |
| GET | `/df/admin/rate-limits` | List rate limits | admin |
| POST | `/df/admin/rate-limits` | Create rate limit | admin |
| DELETE | `/df/admin/rate-limits/{id}` | Delete rate limit | admin |

Interactive docs available at `/docs` once the app is running.

---

## Architecture

```
DreamFactory(app, ...)
    │
    ├── DFMiddleware              (runs on every request)
    │     ├── Opens AsyncSession → request.state.df_db
    │     └── Resolves user (JWT → APIKey) → request.state.df_user
    │
    ├── RateLimitMiddleware       (reads df_user + df_db)
    │     ├── Resolves matching RateLimit rule from DB
    │     ├── Increments counter in backend (memory / Redis)
    │     └── Returns 429 + Retry-After on breach
    │
    └── Admin router  (/df/*)
          ├── /auth/*   – login, register (public)
          └── /admin/*  – CRUD for users, roles, permissions, keys, limits
```

All RBAC checks happen **in the dependency**, not the middleware, so unused
routes pay zero cost.

---

## Testing

```bash
pip install "fastapi-df[test]"
pytest tests_fastapi_df/ -v
```

---

## License

Apache 2.0 — same as DreamFactory itself.

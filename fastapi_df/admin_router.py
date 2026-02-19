"""
Built-in admin router.

Mounted at ``/df`` by default, it provides REST endpoints to manage:

  POST   /df/auth/login           – exchange credentials for JWT
  POST   /df/auth/register        – create a new user account
  POST   /df/auth/refresh         – refresh an access token (returns new JWT)
  DELETE /df/auth/logout          – invalidate token (client-side)

  GET    /df/admin/users          – list users          [admin]
  POST   /df/admin/users          – create user         [admin]
  GET    /df/admin/users/{id}     – get user            [admin]
  PATCH  /df/admin/users/{id}     – update user         [admin]
  DELETE /df/admin/users/{id}     – delete user         [admin]

  GET    /df/admin/roles          – list roles          [admin]
  POST   /df/admin/roles          – create role         [admin]
  PATCH  /df/admin/roles/{id}     – update role         [admin]
  DELETE /df/admin/roles/{id}     – delete role         [admin]
  POST   /df/admin/roles/{id}/permissions – set permissions on role [admin]

  GET    /df/admin/permissions    – list permissions    [admin]
  POST   /df/admin/permissions    – create permission   [admin]

  GET    /df/admin/api-keys       – list API keys       [admin]
  POST   /df/admin/api-keys       – create API key      [self or admin]
  DELETE /df/admin/api-keys/{id}  – revoke API key      [self or admin]

  GET    /df/admin/rate-limits    – list rate limits    [admin]
  POST   /df/admin/rate-limits    – create rate limit   [admin]
  DELETE /df/admin/rate-limits/{id} – delete rate limit [admin]

  GET    /df/me                   – current user profile [authenticated]
  POST   /df/me/api-keys          – create own API key
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from fastapi_df.auth.backends import APIKey, hash_password, verify_password
from fastapi_df.models import Permission, RateLimit, Role, User

# ---------------------------------------------------------------------------
# Pydantic schemas
# ---------------------------------------------------------------------------


class LoginRequest(BaseModel):
    username: str
    password: str


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int  # seconds


class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    email: EmailStr
    password: str = Field(min_length=8)


class UserOut(BaseModel):
    id: int
    username: str
    email: str
    is_active: bool
    is_admin: bool
    roles: List[str]
    created_at: datetime

    model_config = {"from_attributes": True}

    @classmethod
    def from_orm(cls, user: User) -> "UserOut":
        return cls(
            id=user.id,
            username=user.username,
            email=user.email,
            is_active=user.is_active,
            is_admin=user.is_admin,
            roles=[r.name for r in user.roles],
            created_at=user.created_at,
        )


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    email: EmailStr
    password: str = Field(min_length=8)
    is_admin: bool = False
    roles: List[str] = []


class UserUpdate(BaseModel):
    email: Optional[EmailStr] = None
    password: Optional[str] = Field(default=None, min_length=8)
    is_active: Optional[bool] = None
    is_admin: Optional[bool] = None
    roles: Optional[List[str]] = None


class RoleOut(BaseModel):
    id: int
    name: str
    description: Optional[str]
    is_active: bool
    permissions: List[str]

    model_config = {"from_attributes": True}

    @classmethod
    def from_orm(cls, role: Role) -> "RoleOut":
        return cls(
            id=role.id,
            name=role.name,
            description=role.description,
            is_active=role.is_active,
            permissions=[p.name for p in role.permissions],
        )


class RoleCreate(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    description: Optional[str] = None
    permissions: List[str] = []


class RoleUpdate(BaseModel):
    description: Optional[str] = None
    is_active: Optional[bool] = None
    permissions: Optional[List[str]] = None


class PermissionOut(BaseModel):
    id: int
    name: str
    description: Optional[str]

    model_config = {"from_attributes": True}


class PermissionCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    description: Optional[str] = None


class APIKeyOut(BaseModel):
    id: int
    name: str
    key: Optional[str] = None  # only returned on creation
    user_id: int
    is_active: bool
    created_at: datetime
    expires_at: Optional[datetime]
    last_used: Optional[datetime]

    model_config = {"from_attributes": True}


class APIKeyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    expires_at: Optional[datetime] = None
    user_id: Optional[int] = None  # admin only; defaults to self


class RateLimitOut(BaseModel):
    id: int
    role_id: Optional[int]
    user_id: Optional[int]
    endpoint: Optional[str]
    requests: int
    period: int
    priority: int
    is_active: bool

    model_config = {"from_attributes": True}


class RateLimitCreate(BaseModel):
    role_id: Optional[int] = None
    user_id: Optional[int] = None
    endpoint: Optional[str] = None
    requests: int = Field(gt=0)
    period: int = Field(gt=0, description="Window in seconds")
    priority: int = 100


# ---------------------------------------------------------------------------
# Router factory
# ---------------------------------------------------------------------------


def build_admin_router(jwt_backend, prefix: str = "/df") -> APIRouter:
    """Build and return the DreamFactory admin router.

    Injected with the JWT backend so it can issue tokens on login.
    """
    router = APIRouter(prefix=prefix, tags=["DreamFactory"])

    # ── helpers ──────────────────────────────────────────────────────────────

    def _db(request: Request) -> AsyncSession:
        return request.state.df_db

    def _user(request: Request) -> Optional[User]:
        return request.state.df_user

    def _require_auth(request: Request) -> User:
        user = request.state.df_user
        if user is None:
            raise HTTPException(status_code=401, detail="Not authenticated")
        return user

    def _require_admin(request: Request) -> User:
        user = _require_auth(request)
        if not user.is_admin:
            raise HTTPException(status_code=403, detail="Admin access required")
        return user

    async def _get_or_404(db: AsyncSession, model, id: int):
        result = await db.execute(select(model).where(model.id == id))
        obj = result.scalar_one_or_none()
        if obj is None:
            raise HTTPException(status_code=404, detail=f"{model.__name__} not found")
        return obj

    async def _resolve_roles(db: AsyncSession, names: List[str]) -> List[Role]:
        roles = []
        for name in names:
            result = await db.execute(select(Role).where(Role.name == name))
            role = result.scalar_one_or_none()
            if role is None:
                raise HTTPException(status_code=400, detail=f"Role not found: {name!r}")
            roles.append(role)
        return roles

    async def _resolve_permissions(db: AsyncSession, names: List[str]) -> List[Permission]:
        perms = []
        for name in names:
            result = await db.execute(select(Permission).where(Permission.name == name))
            perm = result.scalar_one_or_none()
            if perm is None:
                # Auto-create permission if it doesn't exist
                perm = Permission(name=name)
                db.add(perm)
                await db.flush()
            perms.append(perm)
        return perms

    # ── auth endpoints ────────────────────────────────────────────────────────

    @router.post("/auth/login", response_model=LoginResponse, summary="Login")
    async def login(body: LoginRequest, request: Request):
        db = _db(request)
        result = await db.execute(
            select(User).where(User.username == body.username, User.is_active == True)
        )
        user: Optional[User] = result.scalar_one_or_none()
        if user is None or not verify_password(body.password, user.password_hash):
            raise HTTPException(status_code=401, detail="Invalid credentials")

        user.last_login = datetime.now(timezone.utc)
        db.add(user)

        token = jwt_backend.create_access_token(user)
        return LoginResponse(
            access_token=token,
            expires_in=jwt_backend.ttl_minutes * 60,
        )

    @router.post(
        "/auth/register",
        response_model=UserOut,
        status_code=status.HTTP_201_CREATED,
        summary="Register a new user",
    )
    async def register(body: RegisterRequest, request: Request):
        db = _db(request)
        # Check uniqueness
        for field, value in [("username", body.username), ("email", body.email)]:
            result = await db.execute(select(User).where(getattr(User, field) == value))
            if result.scalar_one_or_none():
                raise HTTPException(status_code=409, detail=f"{field} already taken")

        user = User(
            username=body.username,
            email=body.email,
            password_hash=hash_password(body.password),
        )
        db.add(user)
        await db.flush()
        await db.refresh(user)
        return UserOut.from_orm(user)

    # ── /me ───────────────────────────────────────────────────────────────────

    @router.get("/me", response_model=UserOut, summary="Current user profile")
    async def me(request: Request):
        user = _require_auth(request)
        return UserOut.from_orm(user)

    @router.post(
        "/me/api-keys",
        response_model=APIKeyOut,
        status_code=status.HTTP_201_CREATED,
        summary="Create an API key for yourself",
    )
    async def create_own_api_key(body: APIKeyCreate, request: Request):
        user = _require_auth(request)
        db = _db(request)
        raw = APIKey.generate()
        key = APIKey(
            key=raw,
            name=body.name,
            user_id=user.id,
            expires_at=body.expires_at,
        )
        db.add(key)
        await db.flush()
        await db.refresh(key)
        out = APIKeyOut.model_validate(key)
        out.key = raw
        return out

    # ── admin: users ──────────────────────────────────────────────────────────

    @router.get("/admin/users", response_model=List[UserOut], summary="List users [admin]")
    async def list_users(request: Request):
        _require_admin(request)
        db = _db(request)
        result = await db.execute(select(User))
        return [UserOut.from_orm(u) for u in result.scalars().all()]

    @router.post(
        "/admin/users",
        response_model=UserOut,
        status_code=status.HTTP_201_CREATED,
        summary="Create user [admin]",
    )
    async def create_user(body: UserCreate, request: Request):
        _require_admin(request)
        db = _db(request)
        for field, value in [("username", body.username), ("email", body.email)]:
            result = await db.execute(select(User).where(getattr(User, field) == value))
            if result.scalar_one_or_none():
                raise HTTPException(status_code=409, detail=f"{field} already taken")
        roles = await _resolve_roles(db, body.roles)
        user = User(
            username=body.username,
            email=body.email,
            password_hash=hash_password(body.password),
            is_admin=body.is_admin,
            roles=roles,
        )
        db.add(user)
        await db.flush()
        await db.refresh(user)
        return UserOut.from_orm(user)

    @router.get("/admin/users/{user_id}", response_model=UserOut, summary="Get user [admin]")
    async def get_user(user_id: int, request: Request):
        _require_admin(request)
        user = await _get_or_404(_db(request), User, user_id)
        return UserOut.from_orm(user)

    @router.patch("/admin/users/{user_id}", response_model=UserOut, summary="Update user [admin]")
    async def update_user(user_id: int, body: UserUpdate, request: Request):
        _require_admin(request)
        db = _db(request)
        user: User = await _get_or_404(db, User, user_id)
        if body.email is not None:
            user.email = body.email
        if body.password is not None:
            user.password_hash = hash_password(body.password)
        if body.is_active is not None:
            user.is_active = body.is_active
        if body.is_admin is not None:
            user.is_admin = body.is_admin
        if body.roles is not None:
            user.roles = await _resolve_roles(db, body.roles)
        db.add(user)
        await db.flush()
        await db.refresh(user)
        return UserOut.from_orm(user)

    @router.delete(
        "/admin/users/{user_id}",
        status_code=status.HTTP_204_NO_CONTENT,
        summary="Delete user [admin]",
    )
    async def delete_user(user_id: int, request: Request):
        _require_admin(request)
        db = _db(request)
        user = await _get_or_404(db, User, user_id)
        await db.delete(user)

    # ── admin: roles ──────────────────────────────────────────────────────────

    @router.get("/admin/roles", response_model=List[RoleOut], summary="List roles [admin]")
    async def list_roles(request: Request):
        _require_admin(request)
        result = await _db(request).execute(select(Role))
        return [RoleOut.from_orm(r) for r in result.scalars().all()]

    @router.post(
        "/admin/roles",
        response_model=RoleOut,
        status_code=status.HTTP_201_CREATED,
        summary="Create role [admin]",
    )
    async def create_role(body: RoleCreate, request: Request):
        _require_admin(request)
        db = _db(request)
        result = await db.execute(select(Role).where(Role.name == body.name))
        if result.scalar_one_or_none():
            raise HTTPException(status_code=409, detail="Role already exists")
        perms = await _resolve_permissions(db, body.permissions)
        role = Role(name=body.name, description=body.description, permissions=perms)
        db.add(role)
        await db.flush()
        await db.refresh(role)
        return RoleOut.from_orm(role)

    @router.patch("/admin/roles/{role_id}", response_model=RoleOut, summary="Update role [admin]")
    async def update_role(role_id: int, body: RoleUpdate, request: Request):
        _require_admin(request)
        db = _db(request)
        role: Role = await _get_or_404(db, Role, role_id)
        if body.description is not None:
            role.description = body.description
        if body.is_active is not None:
            role.is_active = body.is_active
        if body.permissions is not None:
            role.permissions = await _resolve_permissions(db, body.permissions)
        db.add(role)
        await db.flush()
        await db.refresh(role)
        return RoleOut.from_orm(role)

    @router.delete(
        "/admin/roles/{role_id}",
        status_code=status.HTTP_204_NO_CONTENT,
        summary="Delete role [admin]",
    )
    async def delete_role(role_id: int, request: Request):
        _require_admin(request)
        db = _db(request)
        role = await _get_or_404(db, Role, role_id)
        await db.delete(role)

    # ── admin: permissions ────────────────────────────────────────────────────

    @router.get(
        "/admin/permissions",
        response_model=List[PermissionOut],
        summary="List permissions [admin]",
    )
    async def list_permissions(request: Request):
        _require_admin(request)
        result = await _db(request).execute(select(Permission))
        return result.scalars().all()

    @router.post(
        "/admin/permissions",
        response_model=PermissionOut,
        status_code=status.HTTP_201_CREATED,
        summary="Create permission [admin]",
    )
    async def create_permission(body: PermissionCreate, request: Request):
        _require_admin(request)
        db = _db(request)
        result = await db.execute(select(Permission).where(Permission.name == body.name))
        if result.scalar_one_or_none():
            raise HTTPException(status_code=409, detail="Permission already exists")
        perm = Permission(name=body.name, description=body.description)
        db.add(perm)
        await db.flush()
        await db.refresh(perm)
        return perm

    # ── admin: API keys ───────────────────────────────────────────────────────

    @router.get(
        "/admin/api-keys", response_model=List[APIKeyOut], summary="List API keys [admin]"
    )
    async def list_api_keys(request: Request):
        _require_admin(request)
        result = await _db(request).execute(select(APIKey))
        return result.scalars().all()

    @router.post(
        "/admin/api-keys",
        response_model=APIKeyOut,
        status_code=status.HTTP_201_CREATED,
        summary="Create API key [admin]",
    )
    async def create_api_key(body: APIKeyCreate, request: Request):
        admin = _require_admin(request)
        db = _db(request)
        target_user_id = body.user_id or admin.id
        raw = APIKey.generate()
        key = APIKey(
            key=raw,
            name=body.name,
            user_id=target_user_id,
            expires_at=body.expires_at,
        )
        db.add(key)
        await db.flush()
        await db.refresh(key)
        out = APIKeyOut.model_validate(key)
        out.key = raw
        return out

    @router.delete(
        "/admin/api-keys/{key_id}",
        status_code=status.HTTP_204_NO_CONTENT,
        summary="Revoke API key [admin]",
    )
    async def revoke_api_key(key_id: int, request: Request):
        _require_admin(request)
        db = _db(request)
        key = await _get_or_404(db, APIKey, key_id)
        await db.delete(key)

    # ── admin: rate limits ────────────────────────────────────────────────────

    @router.get(
        "/admin/rate-limits",
        response_model=List[RateLimitOut],
        summary="List rate limits [admin]",
    )
    async def list_rate_limits(request: Request):
        _require_admin(request)
        result = await _db(request).execute(select(RateLimit))
        return result.scalars().all()

    @router.post(
        "/admin/rate-limits",
        response_model=RateLimitOut,
        status_code=status.HTTP_201_CREATED,
        summary="Create rate limit [admin]",
    )
    async def create_rate_limit(body: RateLimitCreate, request: Request):
        _require_admin(request)
        db = _db(request)
        rl = RateLimit(
            role_id=body.role_id,
            user_id=body.user_id,
            endpoint=body.endpoint,
            requests=body.requests,
            period=body.period,
            priority=body.priority,
        )
        db.add(rl)
        await db.flush()
        await db.refresh(rl)
        return rl

    @router.delete(
        "/admin/rate-limits/{limit_id}",
        status_code=status.HTTP_204_NO_CONTENT,
        summary="Delete rate limit [admin]",
    )
    async def delete_rate_limit(limit_id: int, request: Request):
        _require_admin(request)
        db = _db(request)
        rl = await _get_or_404(db, RateLimit, limit_id)
        await db.delete(rl)

    return router

"""
DreamFactory FastAPI Extension - Built-in Auth Routes

Provides login, logout, refresh, register, and password management
endpoints that mirror DreamFactory's user service API.
"""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, EmailStr, Field

from .auth.dependencies import get_current_user, require_admin
from .exceptions import AuthenticationError, NotFoundError, ValidationError

auth_router = APIRouter()


# ---------------------------------------------------------------------------
# Request / Response schemas
# ---------------------------------------------------------------------------

class LoginRequest(BaseModel):
    email: Optional[str] = None
    username: Optional[str] = None
    password: str

class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int

class RefreshRequest(BaseModel):
    refresh_token: str

class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8)
    name: Optional[str] = None
    username: Optional[str] = None

class ChangePasswordRequest(BaseModel):
    old_password: str
    new_password: str = Field(min_length=8)

class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: str
    username: Optional[str] = None
    name: Optional[str] = None
    is_admin: bool = False
    role_id: Optional[int] = None


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@auth_router.post("/login", response_model=TokenResponse)
async def login(body: LoginRequest, request: Request):
    """Authenticate with email/username + password and receive JWT tokens."""
    df = request.app.state.dreamfactory

    from .auth.models import User
    from sqlalchemy import select, or_

    async with df.database.session() as session:
        conditions = []
        if body.email:
            conditions.append(User.email == body.email)
        if body.username:
            conditions.append(User.username == body.username)
        if not conditions:
            raise ValidationError("Email or username is required.")

        result = await session.execute(
            select(User).where(or_(*conditions), User.is_active.is_(True))
        )
        user = result.scalar_one_or_none()

    if user is None:
        raise AuthenticationError("Invalid credentials.")

    # Verify password
    import hashlib, hmac
    expected = _hash_password(body.password, df.config.jwt.secret)
    if not hmac.compare_digest(user.password_hash, expected):
        raise AuthenticationError("Invalid credentials.")

    # Create tokens
    claims = user.to_claims(df.config.jwt.user_claims)
    tokens = df.jwt_manager.create_token_pair(claims)
    return tokens


@auth_router.post("/logout")
async def logout(request: Request, user=Depends(get_current_user)):
    """Invalidate the current session token (blacklist the JWT)."""
    df = request.app.state.dreamfactory
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    if not token:
        token = request.headers.get("X-DreamFactory-Session-Token", "")
    df.jwt_manager.blacklist_token(token)
    return {"success": True}


@auth_router.post("/refresh", response_model=TokenResponse)
async def refresh(body: RefreshRequest, request: Request):
    """Exchange a refresh token for a new token pair."""
    df = request.app.state.dreamfactory
    tokens = df.jwt_manager.refresh_access_token(body.refresh_token)
    return tokens


@auth_router.post("/register", response_model=UserResponse)
async def register(body: RegisterRequest, request: Request):
    """Register a new user account."""
    df = request.app.state.dreamfactory

    from .auth.models import User
    from sqlalchemy import select

    async with df.database.session() as session:
        # Check for duplicate email
        existing = await session.execute(
            select(User).where(User.email == body.email)
        )
        if existing.scalar_one_or_none():
            raise ValidationError("Email already registered.")

        if body.username:
            existing_username = await session.execute(
                select(User).where(User.username == body.username)
            )
            if existing_username.scalar_one_or_none():
                raise ValidationError("Username already taken.")

        user = User(
            email=body.email,
            username=body.username,
            name=body.name,
            password_hash=_hash_password(body.password, df.config.jwt.secret),
            is_active=True,
            confirmed=False,
        )
        session.add(user)
        await session.flush()
        await session.refresh(user)
        return user


@auth_router.get("/profile", response_model=UserResponse)
async def get_profile(user=Depends(get_current_user)):
    """Get the current user's profile."""
    return user


@auth_router.put("/password")
async def change_password(
    body: ChangePasswordRequest,
    request: Request,
    user=Depends(get_current_user),
):
    """Change the current user's password."""
    df = request.app.state.dreamfactory
    import hmac

    expected = _hash_password(body.old_password, df.config.jwt.secret)
    if not hmac.compare_digest(user.password_hash, expected):
        raise AuthenticationError("Current password is incorrect.")

    from .auth.models import User
    from sqlalchemy import select

    async with df.database.session() as session:
        result = await session.execute(select(User).where(User.id == user.id))
        db_user = result.scalar_one_or_none()
        if db_user is None:
            raise NotFoundError("User not found.")
        db_user.password_hash = _hash_password(body.new_password, df.config.jwt.secret)
        session.add(db_user)

    return {"success": True}


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _hash_password(password: str, secret: str) -> str:
    """Hash a password using PBKDF2-SHA256 with the JWT secret as salt.

    In production, consider using bcrypt or argon2 instead.
    """
    import hashlib
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode(), secret.encode(), iterations=100_000
    ).hex()

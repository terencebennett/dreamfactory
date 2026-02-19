"""
Authentication backends for fastapi-df.

Two backends are provided out-of-the-box:
  • JWTBackend  – short-lived access tokens (HS256 / RS256)
  • APIKeyBackend – long-lived keys sent via header or query param

Both return a resolved ``User`` model instance.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

import fastapi_df.auth.jwt_impl as _jwt
from fastapi_df.models import APIKey, User

import bcrypt as _bcrypt


def hash_password(plain: str) -> str:
    return _bcrypt.hashpw(plain.encode(), _bcrypt.gensalt()).decode()


def verify_password(plain: str, hashed: str) -> bool:
    return _bcrypt.checkpw(plain.encode(), hashed.encode())



# ── JWT ───────────────────────────────────────────────────────────────────────


class JWTBackend:
    """Issue and verify JWT access tokens.

    Args:
        secret_key: HMAC secret (or PEM private key for RS256).
        algorithm:  Signing algorithm.  Default ``HS256``.
        ttl_minutes: Token lifetime.  Default 60 minutes.
        issuer:  Optional ``iss`` claim.
    """

    ALGORITHM_SYMMETRIC = {"HS256", "HS384", "HS512"}

    def __init__(
        self,
        secret_key: str,
        algorithm: str = "HS256",
        ttl_minutes: int = 60,
        issuer: Optional[str] = None,
    ) -> None:
        self.secret_key = secret_key
        self.algorithm = algorithm
        self.ttl_minutes = ttl_minutes
        self.issuer = issuer

    # ------------------------------------------------------------------
    # Token creation
    # ------------------------------------------------------------------

    def create_access_token(self, user: User, extra_claims: Optional[dict] = None) -> str:
        """Mint a signed JWT for *user*."""
        import time as _time

        now = int(_time.time())
        payload: dict = {
            "sub": str(user.id),
            "username": user.username,
            "email": user.email,
            "is_admin": user.is_admin,
            "roles": [r.name for r in user.roles],
            "permissions": list(user.permission_set),
            "iat": now,
            "exp": now + self.ttl_minutes * 60,
        }
        if self.issuer:
            payload["iss"] = self.issuer
        if extra_claims:
            payload.update(extra_claims)
        return _jwt.encode(payload, self.secret_key, algorithm=self.algorithm)

    # ------------------------------------------------------------------
    # Token verification
    # ------------------------------------------------------------------

    def decode_token(self, token: str) -> dict:
        """Decode and validate *token*; raise HTTPException on failure."""
        try:
            return _jwt.decode(token, self.secret_key, algorithm=self.algorithm)
        except _jwt.ExpiredTokenError:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token has expired",
                headers={"WWW-Authenticate": "Bearer"},
            )
        except _jwt.TokenError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Invalid token: {exc}",
                headers={"WWW-Authenticate": "Bearer"},
            )

    def extract_token(self, request: Request) -> Optional[str]:
        """Pull Bearer token from Authorization header."""
        auth = request.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            return auth[7:]
        return None

    async def authenticate(self, request: Request, db: AsyncSession) -> Optional[User]:
        """Resolve the token in the request to a ``User`` (or return None)."""
        token = self.extract_token(request)
        if not token:
            return None
        claims = self.decode_token(token)
        user_id = int(claims["sub"])
        result = await db.execute(select(User).where(User.id == user_id, User.is_active == True))
        return result.scalar_one_or_none()


# ── API Key ───────────────────────────────────────────────────────────────────


class APIKeyBackend:
    """Authenticate via long-lived API keys.

    Keys can be passed:
      • Header: ``X-API-Key: <key>``
      • Query param: ``?api_key=<key>``

    Args:
        header_name:  Request header name.  Default ``X-API-Key``.
        query_param:  Query string parameter.  Default ``api_key``.
    """

    def __init__(
        self,
        header_name: str = "X-API-Key",
        query_param: str = "api_key",
    ) -> None:
        self.header_name = header_name
        self.query_param = query_param

    def extract_key(self, request: Request) -> Optional[str]:
        return request.headers.get(self.header_name) or request.query_params.get(self.query_param)

    async def authenticate(self, request: Request, db: AsyncSession) -> Optional[User]:
        raw_key = self.extract_key(request)
        if not raw_key:
            return None

        result = await db.execute(
            select(APIKey)
            .where(APIKey.key == raw_key, APIKey.is_active == True)
        )
        api_key: Optional[APIKey] = result.scalar_one_or_none()

        if api_key is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key")

        if api_key.is_expired:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="API key expired")

        # Touch last_used (fire-and-forget; not awaited intentionally)
        api_key.last_used = datetime.now(timezone.utc)
        db.add(api_key)

        result2 = await db.execute(
            select(User).where(User.id == api_key.user_id, User.is_active == True)
        )
        user = result2.scalar_one_or_none()
        if user is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")
        return user

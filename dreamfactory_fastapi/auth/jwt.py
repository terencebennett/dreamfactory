"""
DreamFactory FastAPI - JWT Token Management

Handles creation, validation, refresh, and blacklisting of JWT tokens.
Mirrors DreamFactory's tymon/jwt-auth behavior.
"""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from uuid import uuid4

import jwt as pyjwt

from ..config import JWTConfig
from ..exceptions import AuthenticationError, TokenBlacklistedError, TokenExpiredError


class JWTManager:
    """JWT token manager compatible with DreamFactory's token format."""

    def __init__(self, config: JWTConfig | None = None):
        self.config = config or JWTConfig()
        # In-memory blacklist; swap with Redis for production via set_blacklist_backend
        self._blacklist: set[str] = set()

    # ------------------------------------------------------------------
    # Token creation
    # ------------------------------------------------------------------

    def create_token(self, claims: dict[str, Any], token_type: str = "access") -> str:
        """Create a signed JWT with the given claims.

        Args:
            claims: User claims (user_id, email, role_id, is_admin, etc.)
            token_type: "access" or "refresh"
        """
        now = datetime.now(timezone.utc)
        ttl = (
            self.config.ttl_minutes
            if token_type == "access"
            else self.config.refresh_ttl_minutes
        )
        payload = {
            **claims,
            "iat": now,
            "exp": now + timedelta(minutes=ttl),
            "sub": str(claims.get("user_id", "")),
            "jti": uuid4().hex,
            "type": token_type,
        }
        if self.config.issuer:
            payload["iss"] = self.config.issuer

        key = self._signing_key()
        return pyjwt.encode(payload, key, algorithm=self.config.algorithm)

    def create_token_pair(self, claims: dict[str, Any]) -> dict[str, str]:
        """Create both access and refresh tokens."""
        return {
            "access_token": self.create_token(claims, "access"),
            "refresh_token": self.create_token(claims, "refresh"),
            "token_type": "bearer",
            "expires_in": self.config.ttl_minutes * 60,
        }

    # ------------------------------------------------------------------
    # Token validation
    # ------------------------------------------------------------------

    def decode_token(self, token: str, expected_type: str = "access") -> dict[str, Any]:
        """Decode and validate a JWT.

        Raises:
            TokenExpiredError: If the token's exp claim is in the past.
            TokenBlacklistedError: If the token's jti has been blacklisted.
            AuthenticationError: For any other validation failure.
        """
        try:
            payload = pyjwt.decode(
                token,
                self._verification_key(),
                algorithms=[self.config.algorithm],
                options={"require": ["iat", "exp", "sub", "user_id"]},
            )
        except pyjwt.ExpiredSignatureError:
            raise TokenExpiredError()
        except pyjwt.PyJWTError as exc:
            raise AuthenticationError(f"Invalid token: {exc}")

        if payload.get("type") != expected_type:
            raise AuthenticationError(
                f"Expected {expected_type} token, got {payload.get('type')}."
            )

        if self.config.blacklist_enabled:
            jti = payload.get("jti", "")
            if jti in self._blacklist:
                raise TokenBlacklistedError()

        return payload

    def refresh_access_token(self, refresh_token: str, extra_claims: dict | None = None) -> dict[str, str]:
        """Validate a refresh token and issue a new access token."""
        payload = self.decode_token(refresh_token, expected_type="refresh")
        # Blacklist the old refresh token
        self.blacklist_token(refresh_token)
        claims = {k: v for k, v in payload.items() if k not in ("iat", "exp", "jti", "type")}
        if extra_claims:
            claims.update(extra_claims)
        return self.create_token_pair(claims)

    # ------------------------------------------------------------------
    # Blacklisting
    # ------------------------------------------------------------------

    def blacklist_token(self, token: str) -> None:
        """Add a token's jti to the blacklist (logout)."""
        if not self.config.blacklist_enabled:
            return
        try:
            payload = pyjwt.decode(
                token,
                self._verification_key(),
                algorithms=[self.config.algorithm],
                options={"verify_exp": False},
            )
            jti = payload.get("jti")
            if jti:
                self._blacklist.add(jti)
        except pyjwt.PyJWTError:
            pass  # Can't decode → nothing to blacklist

    def set_blacklist_backend(self, backend: "BlacklistBackend") -> None:
        """Plug in an external blacklist backend (e.g. Redis-backed)."""
        self._blacklist = backend

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _signing_key(self) -> str:
        if self.config.algorithm.startswith("RS") or self.config.algorithm.startswith("ES"):
            if self.config.private_key:
                return self.config.private_key
            raise AuthenticationError("Private key required for asymmetric JWT signing.")
        return self.config.secret

    def _verification_key(self) -> str:
        if self.config.algorithm.startswith("RS") or self.config.algorithm.startswith("ES"):
            if self.config.public_key:
                return self.config.public_key
            raise AuthenticationError("Public key required for asymmetric JWT verification.")
        return self.config.secret


class RedisBlacklistBackend:
    """Redis-backed JWT blacklist for production use.

    Implements the set interface (__contains__, add) backed by Redis.
    Token JTIs are stored with a TTL matching the token's remaining lifetime.
    """

    def __init__(self, redis_client: Any, key_prefix: str = "df:jwt:blacklist:"):
        self._redis = redis_client
        self._prefix = key_prefix

    def __contains__(self, jti: str) -> bool:
        return bool(self._redis.exists(f"{self._prefix}{jti}"))

    def add(self, jti: str, ttl_seconds: int = 86400) -> None:
        self._redis.setex(f"{self._prefix}{jti}", ttl_seconds, "1")

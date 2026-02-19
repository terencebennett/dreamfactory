"""
DreamFactory FastAPI Extension - Configuration

Mirrors DreamFactory's .env-based configuration pattern, adapted for Python/FastAPI.
All settings can be overridden via environment variables or passed directly.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Optional


def _env(key: str, default: Any = None, cast: type = str) -> Any:
    """Read an environment variable with optional type casting."""
    val = os.environ.get(key, default)
    if val is None:
        return None
    if cast is bool:
        return str(val).lower() in ("1", "true", "yes", "on")
    return cast(val)


@dataclass
class JWTConfig:
    """JWT authentication settings, mirrors DreamFactory's config/jwt.php."""

    secret: str = field(default_factory=lambda: _env("DF_JWT_SECRET", "change-me-in-production"))
    algorithm: str = field(default_factory=lambda: _env("JWT_ALGO", "HS256"))
    ttl_minutes: int = field(default_factory=lambda: _env("DF_JWT_TTL", 1440, int))
    refresh_ttl_minutes: int = field(default_factory=lambda: _env("DF_JWT_REFRESH_TTL", 20160, int))
    issuer: Optional[str] = field(default_factory=lambda: _env("DF_JWT_ISSUER"))
    # For asymmetric algorithms (RS256, ES256)
    public_key: Optional[str] = field(default_factory=lambda: _env("JWT_PUBLIC_KEY"))
    private_key: Optional[str] = field(default_factory=lambda: _env("JWT_PRIVATE_KEY"))
    # Custom user claims to embed in JWT
    user_claims: list[str] = field(default_factory=lambda: [
        c.strip() for c in _env("DF_JWT_USER_CLAIMS", "").split(",") if c.strip()
    ])
    blacklist_enabled: bool = field(default_factory=lambda: _env("DF_JWT_BLACKLIST_ENABLED", True, bool))


@dataclass
class RateLimitConfig:
    """Rate limiting configuration, mirrors DreamFactory's config/limit.php."""

    enabled: bool = field(default_factory=lambda: _env("DF_RATE_LIMIT_ENABLED", True, bool))
    backend: str = field(default_factory=lambda: _env("LIMIT_CACHE_DRIVER", "memory"))
    # Redis settings for rate limit storage
    redis_url: Optional[str] = field(default_factory=lambda: _env("LIMIT_REDIS_URL"))
    redis_db: int = field(default_factory=lambda: _env("LIMIT_CACHE_DATABASE", 9, int))
    key_prefix: str = field(default_factory=lambda: _env("LIMIT_CACHE_PREFIX", "dreamfactory"))
    # Default limits (requests per window)
    default_limit: int = field(default_factory=lambda: _env("DF_DEFAULT_RATE_LIMIT", 0, int))
    default_period_minutes: int = field(default_factory=lambda: _env("DF_DEFAULT_RATE_PERIOD", 1, int))


@dataclass
class RBACConfig:
    """RBAC configuration."""

    enabled: bool = field(default_factory=lambda: _env("DF_RBAC_ENABLED", True, bool))
    admin_bypass: bool = field(default_factory=lambda: _env("DF_ADMIN_BYPASS_RBAC", True, bool))


@dataclass
class IdentityConfig:
    """Identity pass-through configuration."""

    enabled: bool = field(default_factory=lambda: _env("DF_IDENTITY_PASSTHROUGH", True, bool))
    header_prefix: str = field(default_factory=lambda: _env("DF_IDENTITY_HEADER_PREFIX", "X-DreamFactory-"))
    forward_headers: list[str] = field(default_factory=lambda: [
        h.strip() for h in _env(
            "DF_IDENTITY_FORWARD_HEADERS",
            "Authorization,X-Forwarded-For,X-Forwarded-Host,X-Forwarded-Port"
        ).split(",") if h.strip()
    ])
    embed_user_info: bool = field(default_factory=lambda: _env("DF_IDENTITY_EMBED_USER", True, bool))


@dataclass
class DatabaseConfig:
    """Database configuration for the extension's own tables (users, roles, etc.)."""

    url: str = field(default_factory=lambda: _env(
        "DF_FASTAPI_DB_URL", "sqlite+aiosqlite:///./dreamfactory_fastapi.db"
    ))
    echo: bool = field(default_factory=lambda: _env("DF_DB_ECHO", False, bool))


@dataclass
class DreamFactoryConfig:
    """Top-level configuration aggregating all sub-configs."""

    app_name: str = field(default_factory=lambda: _env("DF_APP_NAME", "DreamFactory FastAPI"))
    api_prefix: str = field(default_factory=lambda: _env("DF_API_ROUTE_PREFIX", "/api/v2"))
    debug: bool = field(default_factory=lambda: _env("DF_DEBUG", False, bool))
    cors_origins: list[str] = field(default_factory=lambda: [
        o.strip() for o in _env("DF_CORS_ORIGINS", "*").split(",") if o.strip()
    ])

    jwt: JWTConfig = field(default_factory=JWTConfig)
    rate_limit: RateLimitConfig = field(default_factory=RateLimitConfig)
    rbac: RBACConfig = field(default_factory=RBACConfig)
    identity: IdentityConfig = field(default_factory=IdentityConfig)
    database: DatabaseConfig = field(default_factory=DatabaseConfig)

    @classmethod
    def from_env(cls) -> "DreamFactoryConfig":
        """Create configuration from environment variables."""
        return cls()

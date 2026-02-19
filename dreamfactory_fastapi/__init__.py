"""
DreamFactory FastAPI Extension
==============================

Brings DreamFactory's enterprise API management capabilities to the
FastAPI framework:

- **Authentication**: JWT tokens + API keys with DreamFactory-compatible claims
- **Universal RBAC**: Role-based access control with service/component/verb granularity
- **Rate Limiting**: Hierarchical limits (global, role, user, service, API key) with pluggable backends
- **Identity Pass-Through**: Forward caller identity to downstream services

Quick Start::

    from dreamfactory_fastapi import create_app

    app = create_app()

Or integrate into an existing FastAPI app::

    from dreamfactory_fastapi import DreamFactoryFastAPI, DreamFactoryConfig
    from dreamfactory_fastapi.auth import get_current_user, require_admin
    from dreamfactory_fastapi.rbac import require_role, require_service_access
"""

__version__ = "1.0.0"

from .app import DreamFactoryFastAPI, create_app
from .config import DreamFactoryConfig
from .database import Database

# Auth
from .auth.dependencies import get_current_user, get_optional_user, require_admin, require_api_key
from .auth.jwt import JWTManager
from .auth.api_key import APIKeyManager

# RBAC
from .rbac.enforcement import RBACEnforcer, require_role, require_service_access
from .rbac.models import Role, RoleServiceAccess

# Rate Limiting
from .rate_limiting.limiter import RateLimiter
from .rate_limiting.backends import InMemoryBackend, RedisBackend, RateLimitBackend
from .rate_limiting.models import RateLimitRule, LimitType

# Identity
from .identity.passthrough import IdentityContext, IdentityPassThrough

# Exceptions
from .exceptions import (
    AuthenticationError,
    DreamFactoryException,
    ForbiddenError,
    InvalidAPIKeyError,
    NotFoundError,
    RateLimitExceededError,
    RoleAccessDeniedError,
    TokenBlacklistedError,
    TokenExpiredError,
    ValidationError,
)

__all__ = [
    # Core
    "create_app",
    "DreamFactoryFastAPI",
    "DreamFactoryConfig",
    "Database",
    # Auth
    "get_current_user",
    "get_optional_user",
    "require_admin",
    "require_api_key",
    "JWTManager",
    "APIKeyManager",
    # RBAC
    "RBACEnforcer",
    "require_role",
    "require_service_access",
    "Role",
    "RoleServiceAccess",
    # Rate Limiting
    "RateLimiter",
    "InMemoryBackend",
    "RedisBackend",
    "RateLimitBackend",
    "RateLimitRule",
    "LimitType",
    # Identity
    "IdentityContext",
    "IdentityPassThrough",
    # Exceptions
    "DreamFactoryException",
    "AuthenticationError",
    "TokenExpiredError",
    "TokenBlacklistedError",
    "InvalidAPIKeyError",
    "ForbiddenError",
    "RoleAccessDeniedError",
    "RateLimitExceededError",
    "NotFoundError",
    "ValidationError",
]

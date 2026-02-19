"""
DreamFactory FastAPI Extension - Exceptions and Error Handlers

Custom exception types matching DreamFactory's error response format.
"""

from __future__ import annotations

from typing import Any, Optional

from fastapi import Request
from fastapi.responses import JSONResponse


class DreamFactoryException(Exception):
    """Base exception for all DreamFactory FastAPI errors."""

    status_code: int = 500
    error_code: str = "INTERNAL_ERROR"

    def __init__(self, message: str = "Internal server error", detail: Any = None):
        self.message = message
        self.detail = detail
        super().__init__(message)

    def to_dict(self) -> dict:
        body: dict[str, Any] = {
            "error": {
                "code": self.status_code,
                "error_code": self.error_code,
                "message": self.message,
            }
        }
        if self.detail is not None:
            body["error"]["detail"] = self.detail
        return body


class AuthenticationError(DreamFactoryException):
    """Raised when authentication fails (missing/invalid token or API key)."""

    status_code = 401
    error_code = "AUTHENTICATION_FAILED"

    def __init__(self, message: str = "Authentication required."):
        super().__init__(message)


class TokenExpiredError(AuthenticationError):
    """Raised when a JWT token has expired."""

    error_code = "TOKEN_EXPIRED"

    def __init__(self, message: str = "Token has expired."):
        super().__init__(message)


class TokenBlacklistedError(AuthenticationError):
    """Raised when a JWT token has been blacklisted (logged out)."""

    error_code = "TOKEN_BLACKLISTED"

    def __init__(self, message: str = "Token has been invalidated."):
        super().__init__(message)


class InvalidAPIKeyError(AuthenticationError):
    """Raised when an API key is missing or invalid."""

    error_code = "INVALID_API_KEY"

    def __init__(self, message: str = "Invalid or missing API key."):
        super().__init__(message)


class ForbiddenError(DreamFactoryException):
    """Raised when the user lacks permission for the requested action."""

    status_code = 403
    error_code = "FORBIDDEN"

    def __init__(self, message: str = "Access denied."):
        super().__init__(message)


class RoleAccessDeniedError(ForbiddenError):
    """Raised when RBAC denies access to a service/resource."""

    error_code = "ROLE_ACCESS_DENIED"

    def __init__(self, role: Optional[str] = None, service: Optional[str] = None):
        parts = ["Access denied"]
        if role:
            parts.append(f"for role '{role}'")
        if service:
            parts.append(f"to service '{service}'")
        super().__init__(" ".join(parts) + ".")


class RateLimitExceededError(DreamFactoryException):
    """Raised when the caller exceeds their rate limit."""

    status_code = 429
    error_code = "RATE_LIMIT_EXCEEDED"

    def __init__(
        self,
        message: str = "Rate limit exceeded.",
        limit: Optional[int] = None,
        period: Optional[int] = None,
        retry_after: Optional[int] = None,
    ):
        self.limit = limit
        self.period = period
        self.retry_after = retry_after
        detail = {}
        if limit is not None:
            detail["limit"] = limit
        if period is not None:
            detail["period_seconds"] = period
        if retry_after is not None:
            detail["retry_after_seconds"] = retry_after
        super().__init__(message, detail=detail or None)


class NotFoundError(DreamFactoryException):
    """Raised when a resource is not found."""

    status_code = 404
    error_code = "NOT_FOUND"

    def __init__(self, message: str = "Resource not found."):
        super().__init__(message)


class ValidationError(DreamFactoryException):
    """Raised for request validation failures."""

    status_code = 422
    error_code = "VALIDATION_ERROR"

    def __init__(self, message: str = "Validation failed.", detail: Any = None):
        super().__init__(message, detail=detail)


# ---------------------------------------------------------------------------
# FastAPI exception handlers
# ---------------------------------------------------------------------------

async def dreamfactory_exception_handler(request: Request, exc: DreamFactoryException) -> JSONResponse:
    """Handle all DreamFactory exceptions with a consistent JSON envelope."""
    headers = {}
    if isinstance(exc, RateLimitExceededError) and exc.retry_after is not None:
        headers["Retry-After"] = str(exc.retry_after)
    return JSONResponse(
        status_code=exc.status_code,
        content=exc.to_dict(),
        headers=headers or None,
    )

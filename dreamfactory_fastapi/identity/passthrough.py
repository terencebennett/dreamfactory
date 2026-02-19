"""
DreamFactory FastAPI - Identity Pass-Through

Captures the caller's identity and prepares headers/context for forwarding
to downstream services. This mirrors DreamFactory's identity propagation
through Remote Web Services (df-rws) and database proxies.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from ..config import IdentityConfig


@dataclass
class IdentityContext:
    """Encapsulates the caller's identity for pass-through to downstream services.

    This object is attached to request.state.identity and can be used when
    making outbound HTTP calls or database connections on behalf of the user.
    """

    user_id: Optional[int] = None
    email: Optional[str] = None
    username: Optional[str] = None
    name: Optional[str] = None
    role_id: Optional[int] = None
    role_name: Optional[str] = None
    is_admin: bool = False
    app_id: Optional[int] = None
    app_name: Optional[str] = None
    # Original request headers to forward
    forwarded_headers: dict[str, str] = field(default_factory=dict)
    # Custom claims from JWT
    custom_claims: dict[str, Any] = field(default_factory=dict)

    def to_headers(self, prefix: str = "X-DreamFactory-") -> dict[str, str]:
        """Build identity headers for forwarding to downstream services.

        Returns headers like:
            X-DreamFactory-User-Id: 42
            X-DreamFactory-Email: user@example.com
            X-DreamFactory-Role: editor
            X-DreamFactory-App: my-app
        """
        headers: dict[str, str] = {}

        if self.user_id is not None:
            headers[f"{prefix}User-Id"] = str(self.user_id)
        if self.email:
            headers[f"{prefix}Email"] = self.email
        if self.username:
            headers[f"{prefix}Username"] = self.username
        if self.name:
            headers[f"{prefix}Name"] = self.name
        if self.role_id is not None:
            headers[f"{prefix}Role-Id"] = str(self.role_id)
        if self.role_name:
            headers[f"{prefix}Role"] = self.role_name
        if self.is_admin:
            headers[f"{prefix}Admin"] = "true"
        if self.app_id is not None:
            headers[f"{prefix}App-Id"] = str(self.app_id)
        if self.app_name:
            headers[f"{prefix}App"] = self.app_name

        # Include custom claims
        for key, value in self.custom_claims.items():
            header_key = f"{prefix}{key.replace('_', '-').title()}"
            headers[header_key] = str(value)

        # Include forwarded headers
        headers.update(self.forwarded_headers)

        return headers


class IdentityPassThrough:
    """Builds identity context from the current request for downstream forwarding."""

    def __init__(self, config: IdentityConfig | None = None):
        self.config = config or IdentityConfig()

    def build_context(
        self,
        user: Any = None,
        app: Any = None,
        token_payload: dict | None = None,
        request_headers: dict[str, str] | None = None,
    ) -> IdentityContext:
        """Build an IdentityContext from the current request state.

        Args:
            user: The authenticated User ORM object
            app: The authenticated App ORM object
            token_payload: Decoded JWT claims
            request_headers: Original request headers
        """
        ctx = IdentityContext()

        # Populate from user
        if user is not None:
            ctx.user_id = user.id
            ctx.email = getattr(user, "email", None)
            ctx.username = getattr(user, "username", None)
            ctx.name = getattr(user, "name", None)
            ctx.role_id = getattr(user, "role_id", None)
            ctx.is_admin = getattr(user, "is_admin", False)
            role = getattr(user, "role", None)
            if role:
                ctx.role_name = role.name

        # Populate from app
        if app is not None:
            ctx.app_id = app.id
            ctx.app_name = app.name

        # Extract custom claims from JWT payload
        if token_payload and self.config.embed_user_info:
            standard_claims = {"iat", "exp", "sub", "jti", "type", "iss", "user_id", "email", "is_admin", "role_id"}
            ctx.custom_claims = {
                k: v for k, v in token_payload.items() if k not in standard_claims
            }

        # Forward configured headers from the original request
        if request_headers and self.config.forward_headers:
            for header_name in self.config.forward_headers:
                value = request_headers.get(header_name) or request_headers.get(header_name.lower())
                if value:
                    ctx.forwarded_headers[header_name] = value

        return ctx

"""
DreamFactory FastAPI Extension - All ORM Models

Consolidated model definitions to avoid circular imports between
auth, RBAC, and rate-limiting modules. All tables are defined here,
and subpackages import from this module.
"""

from __future__ import annotations

import secrets
from datetime import datetime
from enum import Enum
from typing import Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base


# ---------------------------------------------------------------------------
# RBAC Models
# ---------------------------------------------------------------------------

class Role(Base):
    """Named role with associated service access rules."""

    __tablename__ = "df_role"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )

    # Relationships
    service_accesses: Mapped[list["RoleServiceAccess"]] = relationship(
        "RoleServiceAccess", back_populates="role", lazy="selectin", cascade="all, delete-orphan"
    )
    users: Mapped[list["User"]] = relationship("User", back_populates="role", lazy="noload")


class RoleServiceAccess(Base):
    """Maps a role to a service with verb-level and resource-level access control.

    This mirrors DreamFactory's role-service-access pivot table.

    Fields:
        service: Name of the service (e.g., "db", "files", "api/users")
        component: Optional resource path within the service (e.g., "contacts", "_table/orders")
        verbs: Comma-separated HTTP verbs allowed (e.g., "GET,POST" or "*" for all)
        filters: Optional JSON filter expression for row-level access control
        filter_op: Logical operator for combining filters ("AND" / "OR")
        requestor_mask: Bitmask controlling who can access (1=API, 2=SCRIPT, 3=BOTH)
    """

    __tablename__ = "df_role_service_access"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    role_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("df_role.id", ondelete="CASCADE"), nullable=False, index=True
    )
    service: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    component: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    verbs: Mapped[str] = mapped_column(String(64), nullable=False, default="*")
    filters: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    filter_op: Mapped[str] = mapped_column(String(8), nullable=False, default="AND")
    requestor_mask: Mapped[int] = mapped_column(Integer, nullable=False, default=3)

    role: Mapped["Role"] = relationship("Role", back_populates="service_accesses")

    def allows_verb(self, verb: str) -> bool:
        """Check if this access rule allows the given HTTP verb."""
        if self.verbs == "*":
            return True
        allowed = {v.strip().upper() for v in self.verbs.split(",")}
        return verb.upper() in allowed

    def matches_component(self, component: Optional[str]) -> bool:
        """Check if this rule applies to the given resource component."""
        if self.component is None or self.component == "*":
            return True
        if component is None:
            return True
        # Support wildcard suffix matching: "contacts/*" matches "contacts/123"
        if self.component.endswith("/*"):
            prefix = self.component[:-2]
            return component == prefix or component.startswith(prefix + "/")
        return self.component == component


# ---------------------------------------------------------------------------
# Auth Models
# ---------------------------------------------------------------------------

class User(Base):
    """Platform user, mirrors DreamFactory's df_user table."""

    __tablename__ = "df_user"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    username: Mapped[Optional[str]] = mapped_column(String(255), unique=True, nullable=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    role_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("df_role.id", ondelete="SET NULL"), nullable=True
    )
    ldap_username: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    confirmed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )

    # Relationships
    role: Mapped[Optional["Role"]] = relationship("Role", back_populates="users", lazy="selectin")

    def to_claims(self, extra_fields: list[str] | None = None) -> dict:
        """Build JWT claims payload for this user."""
        claims = {
            "user_id": self.id,
            "email": self.email,
            "is_admin": self.is_admin,
            "role_id": self.role_id,
        }
        if extra_fields:
            for f in extra_fields:
                val = getattr(self, f, None)
                if val is not None:
                    claims[f] = val
        return claims


class App(Base):
    """Application with API key, mirrors DreamFactory's app table."""

    __tablename__ = "df_app"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    api_key: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True,
        default=lambda: secrets.token_hex(32),
    )
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    role_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("df_role.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    role: Mapped[Optional["Role"]] = relationship("Role", lazy="selectin")


# ---------------------------------------------------------------------------
# Rate Limiting Models
# ---------------------------------------------------------------------------

class LimitType(str, Enum):
    """Scope at which a rate limit applies."""
    GLOBAL = "global"
    ROLE = "role"
    USER = "user"
    SERVICE = "service"
    ROLE_SERVICE = "role_service"
    API_KEY = "api_key"


class RateLimitRule(Base):
    """Configurable rate limit rule stored in the database."""

    __tablename__ = "df_rate_limit"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    limit_type: Mapped[str] = mapped_column(String(32), nullable=False, default=LimitType.GLOBAL)
    role_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("df_role.id", ondelete="CASCADE"), nullable=True
    )
    user_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("df_user.id", ondelete="CASCADE"), nullable=True
    )
    service: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    api_key_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("df_app.id", ondelete="CASCADE"), nullable=True
    )
    max_requests: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    period_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=60)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    def build_cache_key(self, request_user_id: Optional[int] = None,
                        request_role_id: Optional[int] = None,
                        request_service: Optional[str] = None,
                        request_api_key_id: Optional[int] = None) -> str:
        """Build the cache key for tracking this rule's counter."""
        parts = ["df", "limit"]
        if self.limit_type == LimitType.GLOBAL:
            parts.append("global")
        elif self.limit_type == LimitType.ROLE:
            parts.append(f"role:{self.role_id or request_role_id}")
        elif self.limit_type == LimitType.USER:
            parts.append(f"user:{self.user_id or request_user_id}")
        elif self.limit_type == LimitType.SERVICE:
            parts.append(f"service:{self.service or request_service}")
        elif self.limit_type == LimitType.ROLE_SERVICE:
            parts.append(f"role:{self.role_id or request_role_id}")
            parts.append(f"service:{self.service or request_service}")
        elif self.limit_type == LimitType.API_KEY:
            parts.append(f"apikey:{self.api_key_id or request_api_key_id}")
        return ":".join(parts)

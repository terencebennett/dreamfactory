"""
Core SQLAlchemy models for fastapi-df.

All tables are prefixed with `df_` to avoid conflicts.
"""
from __future__ import annotations

import secrets
import uuid
from datetime import datetime, timezone
from typing import List, Optional

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Table,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


# ── many-to-many join tables ──────────────────────────────────────────────────

user_roles = Table(
    "df_user_roles",
    Base.metadata,
    Column("user_id", Integer, ForeignKey("df_users.id", ondelete="CASCADE"), primary_key=True),
    Column("role_id", Integer, ForeignKey("df_roles.id", ondelete="CASCADE"), primary_key=True),
)

role_permissions = Table(
    "df_role_permissions",
    Base.metadata,
    Column("role_id", Integer, ForeignKey("df_roles.id", ondelete="CASCADE"), primary_key=True),
    Column(
        "permission_id",
        Integer,
        ForeignKey("df_permissions.id", ondelete="CASCADE"),
        primary_key=True,
    ),
)


# ── core models ───────────────────────────────────────────────────────────────


class User(Base):
    """Application user."""

    __tablename__ = "df_users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    last_login: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    roles: Mapped[List[Role]] = relationship(
        "Role", secondary=user_roles, back_populates="users", lazy="selectin"
    )
    api_keys: Mapped[List[APIKey]] = relationship(
        "APIKey", back_populates="user", cascade="all, delete-orphan"
    )

    def has_permission(self, permission: str) -> bool:
        """Check if user has a specific permission (or wildcard match)."""
        if self.is_admin:
            return True
        for role in self.roles:
            if role.has_permission(permission):
                return True
        return False

    def has_role(self, role_name: str) -> bool:
        return any(r.name == role_name for r in self.roles)

    @property
    def permission_set(self) -> set[str]:
        """All resolved permissions across all roles."""
        if self.is_admin:
            return {"*"}
        perms: set[str] = set()
        for role in self.roles:
            for p in role.permissions:
                perms.add(p.name)
        return perms

    def __repr__(self) -> str:
        return f"<User id={self.id} username={self.username!r}>"


class Role(Base):
    """Named role that aggregates permissions."""

    __tablename__ = "df_roles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )

    users: Mapped[List[User]] = relationship(
        "User", secondary=user_roles, back_populates="roles"
    )
    permissions: Mapped[List[Permission]] = relationship(
        "Permission", secondary=role_permissions, back_populates="roles", lazy="selectin"
    )
    rate_limits: Mapped[List[RateLimit]] = relationship(
        "RateLimit", back_populates="role", cascade="all, delete-orphan"
    )

    def has_permission(self, permission: str) -> bool:
        """Wildcard-aware permission check.

        Supports patterns like:
          - ``users.read``       – exact match
          - ``users.*``          – any action on users
          - ``*``                – everything
        """
        for p in self.permissions:
            if _permission_matches(p.name, permission):
                return True
        return False

    def __repr__(self) -> str:
        return f"<Role id={self.id} name={self.name!r}>"


class Permission(Base):
    """A named capability string.

    Naming convention (DreamFactory-style):
        ``<service>.<component>.<verb>``  e.g. ``db.users.read``
        ``<service>.*``                   e.g. ``db.*``
        ``*``                             – super-admin wildcard

    Simpler strings like ``users.read`` are equally valid.
    """

    __tablename__ = "df_permissions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    roles: Mapped[List[Role]] = relationship(
        "Role", secondary=role_permissions, back_populates="permissions"
    )

    def __repr__(self) -> str:
        return f"<Permission id={self.id} name={self.name!r}>"


class APIKey(Base):
    """Long-lived API key (alternative to JWT)."""

    __tablename__ = "df_api_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    key: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("df_users.id", ondelete="CASCADE"), nullable=False
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    user: Mapped[User] = relationship("User", back_populates="api_keys")

    @staticmethod
    def generate() -> str:
        return secrets.token_urlsafe(48)

    @property
    def is_expired(self) -> bool:
        if self.expires_at is None:
            return False
        return datetime.now(timezone.utc) > self.expires_at

    def __repr__(self) -> str:
        return f"<APIKey id={self.id} name={self.name!r} user_id={self.user_id}>"


class RateLimit(Base):
    """Rate limit rule scoped to a role, user, or endpoint pattern.

    Rules are evaluated in priority order (lowest number first).
    The first matching rule wins.
    """

    __tablename__ = "df_rate_limits"
    __table_args__ = (UniqueConstraint("role_id", "user_id", "endpoint", name="uq_df_rate_limit"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)

    # Scope – at least one must be set.  All set = AND match.
    role_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("df_roles.id", ondelete="CASCADE"), nullable=True, index=True
    )
    user_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("df_users.id", ondelete="CASCADE"), nullable=True, index=True
    )
    # glob-style endpoint pattern: ``/users/*``, ``*``, ``/api/v1/items``
    endpoint: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)

    # Limit definition
    requests: Mapped[int] = mapped_column(Integer, nullable=False)  # max requests
    period: Mapped[int] = mapped_column(Integer, nullable=False)    # window in seconds

    priority: Mapped[int] = mapped_column(Integer, default=100, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    role: Mapped[Optional[Role]] = relationship("Role", back_populates="rate_limits")

    def __repr__(self) -> str:
        return (
            f"<RateLimit id={self.id} requests={self.requests}/period={self.period}s "
            f"role={self.role_id} user={self.user_id} endpoint={self.endpoint!r}>"
        )


# ── helpers ───────────────────────────────────────────────────────────────────


def _permission_matches(pattern: str, required: str) -> bool:
    """Return True if *pattern* (stored) satisfies *required* (requested).

    Supports ``*`` wildcards at any segment level.

    Examples::

        _permission_matches("*", "anything")          → True
        _permission_matches("users.*", "users.read")  → True
        _permission_matches("users.read", "users.*")  → False  (stored is more specific)
    """
    if pattern == "*":
        return True
    if pattern == required:
        return True
    p_parts = pattern.split(".")
    r_parts = required.split(".")
    if len(p_parts) != len(r_parts):
        # Allow trailing wildcard to match longer required strings
        if p_parts[-1] == "*" and required.startswith(".".join(p_parts[:-1]) + "."):
            return True
        return False
    return all(pp == rp or pp == "*" for pp, rp in zip(p_parts, r_parts))

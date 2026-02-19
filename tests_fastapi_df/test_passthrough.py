"""Tests for identity pass-through."""
from __future__ import annotations

import time

import pytest

from fastapi_df.auth.passthrough import IdentityPassthrough


class _FakeUser:
    """Lightweight duck-typed stand-in for the SQLAlchemy User model."""

    def __init__(self, **kwargs):
        self.id = kwargs.get("id", 1)
        self.username = kwargs.get("username", "alice")
        self.email = kwargs.get("email", "alice@example.com")
        self.is_admin = kwargs.get("is_admin", False)
        self.roles = []

    @property
    def permission_set(self):
        return {"*"} if self.is_admin else set()


def _make_user(**kwargs) -> _FakeUser:
    return _FakeUser(**kwargs)


class TestIdentityPassthrough:
    def test_roundtrip(self):
        pt = IdentityPassthrough(secret="test-secret")
        user = _make_user()
        headers = pt.build_headers(user)
        identity = pt.verify_headers(headers)
        assert identity["user_id"] == 1
        assert identity["username"] == "alice"

    def test_tampered_signature_rejected(self):
        from fastapi import HTTPException

        pt = IdentityPassthrough(secret="test-secret")
        user = _make_user()
        headers = pt.build_headers(user)
        headers["X-DF-Signature"] = "bad-signature"

        with pytest.raises(HTTPException) as exc_info:
            pt.verify_headers(headers)
        assert exc_info.value.status_code == 401

    def test_expired_timestamp_rejected(self):
        from fastapi import HTTPException

        pt = IdentityPassthrough(secret="test-secret", max_age_s=1)
        user = _make_user()
        headers = pt.build_headers(user)
        # Forge an old timestamp
        headers["X-DF-Timestamp"] = str(int(time.time()) - 100)
        # Recompute signature with the forged timestamp
        import hashlib, hmac, json

        identity_json = headers["X-DF-Identity"]
        ts = headers["X-DF-Timestamp"]
        message = f"{ts}.{identity_json}".encode()
        headers["X-DF-Signature"] = hmac.new(b"test-secret", message, hashlib.sha256).hexdigest()

        with pytest.raises(HTTPException) as exc_info:
            pt.verify_headers(headers)
        assert exc_info.value.status_code == 401
        assert "expired" in exc_info.value.detail.lower()

    def test_missing_headers_rejected(self):
        from fastapi import HTTPException

        pt = IdentityPassthrough(secret="test-secret")
        with pytest.raises(HTTPException):
            pt.verify_headers({})

    def test_wrong_secret_rejected(self):
        from fastapi import HTTPException

        pt_signer = IdentityPassthrough(secret="secret-A")
        pt_verifier = IdentityPassthrough(secret="secret-B")
        user = _make_user()
        headers = pt_signer.build_headers(user)
        with pytest.raises(HTTPException):
            pt_verifier.verify_headers(headers)

    def test_extra_claims(self):
        pt = IdentityPassthrough(secret="test-secret")
        user = _make_user(is_admin=True)
        headers = pt.build_headers(user, extra={"tenant_id": "acme"})
        identity = pt.verify_headers(headers)
        assert identity["tenant_id"] == "acme"
        assert identity["is_admin"] is True

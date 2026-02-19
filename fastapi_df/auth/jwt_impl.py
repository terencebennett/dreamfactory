"""
Minimal pure-Python JWT implementation (HS256 only).

Avoids the ``cryptography`` C-extension dependency, making the library
trivially installable everywhere.  RS256 / ES256 can be added by supplying
a custom ``JWTBackend`` subclass.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any, Optional


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(s: str) -> bytes:
    # Re-pad
    pad = 4 - len(s) % 4
    if pad != 4:
        s += "=" * pad
    return base64.urlsafe_b64decode(s)


def encode(payload: dict, secret: str, algorithm: str = "HS256") -> str:
    """Encode *payload* as a signed JWT string."""
    if algorithm != "HS256":
        raise NotImplementedError(f"Only HS256 is supported; got {algorithm!r}")

    header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{header}.{body}"
    sig = hmac.new(secret.encode(), signing_input.encode(), hashlib.sha256).digest()
    return f"{signing_input}.{_b64url_encode(sig)}"


def decode(token: str, secret: str, algorithm: str = "HS256") -> dict:
    """Decode and verify *token*.  Returns claims dict.

    Raises:
        ValueError: token structure is invalid or signature verification fails.
        ExpiredTokenError: ``exp`` claim is in the past.
        TokenError: any other validation failure.
    """
    parts = token.split(".")
    if len(parts) != 3:
        raise TokenError("Malformed JWT (expected 3 parts)")

    header_b64, body_b64, sig_b64 = parts
    signing_input = f"{header_b64}.{body_b64}"

    # Verify signature
    expected_sig = hmac.new(secret.encode(), signing_input.encode(), hashlib.sha256).digest()
    try:
        actual_sig = _b64url_decode(sig_b64)
    except Exception:
        raise TokenError("Cannot decode signature")

    if not hmac.compare_digest(expected_sig, actual_sig):
        raise TokenError("Signature verification failed")

    # Decode payload
    try:
        claims: dict = json.loads(_b64url_decode(body_b64))
    except Exception:
        raise TokenError("Cannot decode payload")

    # Validate claims
    now = int(time.time())
    if "exp" in claims and now >= int(claims["exp"]):
        raise ExpiredTokenError("Token has expired")
    if "nbf" in claims and now < int(claims["nbf"]):
        raise TokenError("Token not yet valid")

    return claims


class TokenError(ValueError):
    pass


class ExpiredTokenError(TokenError):
    pass

"""
Identity pass-through helpers.

When your FastAPI service proxies requests to downstream services (databases,
microservices, third-party APIs), you often need to forward the authenticated
user's identity so the downstream system can apply its own access controls.

``IdentityPassthrough`` builds a set of signed headers from the resolved
``User`` object.  The downstream service verifies the signature with the
same shared secret.

Usage (client side – your FastAPI service)::

    import httpx
    from fastapi_df.auth.passthrough import IdentityPassthrough

    passthrough = IdentityPassthrough(secret="shared-secret")

    @app.get("/proxy/data")
    async def proxy(user = Depends(df.require_auth)):
        headers = passthrough.build_headers(user)
        async with httpx.AsyncClient() as client:
            resp = await client.get("http://downstream/data", headers=headers)
        return resp.json()

Usage (server side – your downstream service)::

    passthrough = IdentityPassthrough(secret="shared-secret")

    @app.get("/data")
    async def data(request: Request):
        identity = passthrough.verify_headers(request.headers)
        # identity["user_id"], identity["username"], identity["roles"] …
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Dict, Optional

from fastapi import HTTPException, status

from fastapi_df.models import User

_HEADER_PREFIX = "X-DF-"
_SIG_HEADER = "X-DF-Signature"
_TS_HEADER = "X-DF-Timestamp"
_IDENTITY_HEADER = "X-DF-Identity"


class IdentityPassthrough:
    """Sign and verify user identity headers for downstream service calls.

    Args:
        secret:     Shared HMAC secret between upstream and downstream.
        max_age_s:  Maximum age (seconds) of a signed identity before it is
                    considered replayed/stale.  Default 30 s.
    """

    def __init__(self, secret: str, max_age_s: int = 30) -> None:
        self.secret = secret.encode()
        self.max_age_s = max_age_s

    # ------------------------------------------------------------------

    def build_headers(self, user: User, extra: Optional[Dict] = None) -> Dict[str, str]:
        """Return HTTP headers that carry *user*'s identity.

        The headers are:
          - ``X-DF-Identity``  – JSON-encoded identity payload (base64-safe)
          - ``X-DF-Timestamp`` – Unix timestamp (int)
          - ``X-DF-Signature`` – HMAC-SHA256 of ``timestamp + "." + identity``
        """
        ts = str(int(time.time()))
        payload: Dict = {
            "user_id": user.id,
            "username": user.username,
            "email": user.email,
            "is_admin": user.is_admin,
            "roles": [r.name for r in user.roles],
            "permissions": list(user.permission_set),
        }
        if extra:
            payload.update(extra)
        identity_json = json.dumps(payload, separators=(",", ":"), sort_keys=True)
        sig = self._sign(ts, identity_json)
        return {
            _IDENTITY_HEADER: identity_json,
            _TS_HEADER: ts,
            _SIG_HEADER: sig,
        }

    def verify_headers(self, headers: dict) -> Dict:
        """Verify signed headers from an upstream DreamFactory proxy.

        Returns the decoded identity dict on success.
        Raises ``HTTPException(401)`` on failure.
        """
        identity_json = headers.get(_IDENTITY_HEADER)
        ts_str = headers.get(_TS_HEADER)
        sig = headers.get(_SIG_HEADER)

        if not (identity_json and ts_str and sig):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing identity passthrough headers",
            )

        # Check timestamp freshness
        try:
            ts = int(ts_str)
        except ValueError:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Bad timestamp")

        age = abs(int(time.time()) - ts)
        if age > self.max_age_s:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Identity header expired (age={age}s, max={self.max_age_s}s)",
            )

        # Verify signature
        expected = self._sign(ts_str, identity_json)
        if not hmac.compare_digest(expected, sig):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid identity signature",
            )

        try:
            return json.loads(identity_json)
        except json.JSONDecodeError:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Malformed identity payload",
            )

    # ------------------------------------------------------------------

    def _sign(self, ts: str, identity_json: str) -> str:
        message = f"{ts}.{identity_json}".encode()
        return hmac.new(self.secret, message, hashlib.sha256).hexdigest()

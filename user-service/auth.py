"""
User Service — JWT Authentication Helpers

Provides token creation and validation.  Uses HS256 with a shared secret.
In a production system the secret would be injected via Vault or a k8s Secret.
"""

from __future__ import annotations

import hmac
import hashlib
import base64
import json
import time
import logging
from typing import Optional

logger = logging.getLogger("user-service.auth")

# Secret shared with the API Gateway (injected via env in docker-compose)
import os
JWT_SECRET: str = os.getenv("JWT_SECRET", "dev-secret-change-in-production")
TOKEN_TTL_SECONDS: int = int(os.getenv("TOKEN_TTL_SECONDS", "3600"))


# ── Minimal JWT implementation (no external dependency) ──────────────────────


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(s: str) -> bytes:
    padding = 4 - len(s) % 4
    return base64.urlsafe_b64decode(s + "=" * padding)


def create_token(user_id: str, username: str, role: str) -> str:
    """Produce a signed JWT-like token for the given user."""
    header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = _b64url_encode(
        json.dumps(
            {
                "sub": user_id,
                "username": username,
                "role": role,
                "iat": int(time.time()),
                "exp": int(time.time()) + TOKEN_TTL_SECONDS,
            }
        ).encode()
    )
    signing_input = f"{header}.{payload}"
    sig = hmac.new(
        JWT_SECRET.encode(), signing_input.encode(), hashlib.sha256
    ).digest()
    signature = _b64url_encode(sig)
    token = f"{header}.{payload}.{signature}"
    logger.debug("Token issued for user_id=%s role=%s", user_id, role)
    return token


def verify_token(token: str) -> Optional[dict]:
    """
    Verify token signature and expiry.

    Returns the decoded payload dict on success, or None on failure.
    """
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        header_b64, payload_b64, provided_sig = parts
        signing_input = f"{header_b64}.{payload_b64}"
        expected_sig = _b64url_encode(
            hmac.new(
                JWT_SECRET.encode(), signing_input.encode(), hashlib.sha256
            ).digest()
        )
        if not hmac.compare_digest(provided_sig, expected_sig):
            logger.warning("Token signature mismatch")
            return None
        payload = json.loads(_b64url_decode(payload_b64))
        if payload.get("exp", 0) < time.time():
            logger.warning("Token expired for sub=%s", payload.get("sub"))
            return None
        return payload
    except Exception as exc:
        logger.debug("Token verification error: %s", exc)
        return None


def extract_bearer_token(authorization_header: str) -> Optional[str]:
    """Parse the raw Authorization header value and return the token string."""
    if not authorization_header:
        return None
    parts = authorization_header.strip().split(" ", 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1]
    return None

"""Authentication: JWT bearer tokens for users, HMAC-signed webhooks with replay protection."""
from __future__ import annotations

import hashlib
import hmac
import time
from dataclasses import dataclass

import jwt

JWT_ALG = "HS256"
WEBHOOK_TOLERANCE_S = 300


@dataclass(frozen=True)
class Principal:
    user_id: str
    tenant_id: str
    role: str  # "admin" | "member"


def issue_token(secret: str, user_id: str, tenant_id: str, role: str, ttl_s: int = 900) -> str:
    now = int(time.time())
    return jwt.encode({"sub": user_id, "tid": tenant_id, "role": role, "iat": now, "exp": now + ttl_s},
                      secret, algorithm=JWT_ALG)


def verify_token(secret: str, token: str) -> Principal:
    # Pin the algorithm: never trust the alg header from the token itself.
    claims = jwt.decode(token, secret, algorithms=[JWT_ALG], options={"require": ["exp", "sub", "tid", "role"]})
    if claims["role"] not in ("admin", "member"):
        raise jwt.InvalidTokenError("unknown role")
    return Principal(claims["sub"], claims["tid"], claims["role"])


def sign_webhook(secret: str, body: bytes, timestamp: int) -> str:
    mac = hmac.new(secret.encode(), f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={mac}"


class WebhookRejected(Exception):
    pass


def verify_webhook(secret: str, body: bytes, header: str, now: float | None = None) -> None:
    now = time.time() if now is None else now
    try:
        parts = dict(p.split("=", 1) for p in header.split(","))
        ts = int(parts["t"])
        sig = parts["v1"]
    except (ValueError, KeyError) as e:
        raise WebhookRejected("malformed signature header") from e
    if abs(now - ts) > WEBHOOK_TOLERANCE_S:
        raise WebhookRejected("timestamp outside tolerance (possible replay)")
    expected = sign_webhook(secret, body, ts).split(",v1=")[1]
    if not hmac.compare_digest(expected, sig):
        raise WebhookRejected("signature mismatch")

"""Password hashing and JWT helpers."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import jwt
from pwdlib import PasswordHash

from secure_chat_relay.config import settings


password_hasher = PasswordHash.recommended()


def hash_password(password: str) -> str:
    """Return a one-way Argon2 password hash."""

    return password_hasher.hash(password)


def verify_password(password: str, stored_hash: str) -> bool:
    """Check a password against its stored hash."""

    return password_hasher.verify(password, stored_hash)


def create_access_token(user_id: str) -> str:
    """Create a signed token that expires after the configured lifetime."""

    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=settings.access_token_minutes)

    claims = {
        "sub": user_id,
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "iat": now,
        "exp": expires_at,
        "jti": str(uuid4()),
    }

    return jwt.encode(
        claims,
        settings.jwt_secret,
        algorithm="HS256",
    )


def decode_access_token(token: str) -> dict[str, object]:
    """Verify the token signature, issuer, audience, and required claims."""

    return jwt.decode(
        token,
        settings.jwt_secret,
        algorithms=["HS256"],
        issuer=settings.jwt_issuer,
        audience=settings.jwt_audience,
        options={
            "require": ["sub", "iss", "aud", "iat", "exp", "jti"],
        },
    )
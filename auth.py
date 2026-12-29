"""Password hashing (Argon2) and JWT token management (PyJWT/HS256)."""

import os
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from typing import Any

import jwt
from dotenv import load_dotenv
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher

load_dotenv()

JWT_ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_HOURS = 24

_password_hasher = PasswordHash((Argon2Hasher(),))


class InvalidTokenError(Exception):
    """Raised when a JWT access token is invalid, malformed, or fails checks."""


class TokenExpiredError(InvalidTokenError):
    """Raised when a JWT access token has passed its expiration claim."""


def hash_password(password: str) -> str:
    """Hash a plain-text password using Argon2id."""
    return _password_hasher.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plain-text password against a stored Argon2 hash."""
    if not plain_password or not hashed_password:
        return False
    try:
        return _password_hasher.verify(plain_password, hashed_password)
    except Exception:
        return False


@lru_cache(maxsize=1)
def get_dummy_hash() -> str:
    """Return a cached Argon2 hash used to equalize login timing for unknown emails."""
    return _password_hasher.hash("dummy-timing-equalization-password")


def get_jwt_secret_key() -> str:
    """Load the JWT signing secret from environment variables.

    Raises RuntimeError if JWT_SECRET_KEY is missing or blank so the server
    never falls back to an insecure hardcoded secret.
    """
    secret_key = os.getenv("JWT_SECRET_KEY", "").strip()
    if not secret_key:
        raise RuntimeError(
            "JWT_SECRET_KEY environment variable is not set. "
            "Configure it in your environment or .env file."
        )
    return secret_key


def create_access_token(
    user_id: int | str,
    expires_delta: timedelta | None = None,
) -> str:
    """Generate a signed HS256 JWT access token with sub, iat, and exp claims."""
    now = datetime.now(timezone.utc)
    expire = now + (
        expires_delta
        if expires_delta is not None
        else timedelta(hours=ACCESS_TOKEN_EXPIRE_HOURS)
    )

    payload: dict[str, Any] = {
        "sub": str(user_id),
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
    }

    return jwt.encode(payload, get_jwt_secret_key(), algorithm=JWT_ALGORITHM)


def verify_access_token(token: str) -> dict[str, Any]:
    """Decode and verify a JWT access token.

    Returns the verified claims dictionary on success.
    Raises TokenExpiredError if expired, or InvalidTokenError otherwise.
    """
    if not token or not isinstance(token, str):
        raise InvalidTokenError("Invalid access token.")

    try:
        payload = jwt.decode(
            token,
            get_jwt_secret_key(),
            algorithms=[JWT_ALGORITHM],
            options={"require": ["sub", "iat", "exp"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise TokenExpiredError("Access token has expired.") from exc
    except jwt.InvalidTokenError as exc:
        raise InvalidTokenError("Invalid access token.") from exc

    subject = payload.get("sub")
    if not isinstance(subject, str) or not subject.strip():
        raise InvalidTokenError("Invalid access token.")

    return payload

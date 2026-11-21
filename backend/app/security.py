"""Cryptographic primitives: password hashing, JWTs, opaque tokens, sensor credentials."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from app.config import get_settings

_hasher = PasswordHasher()  # argon2id, library defaults (RFC 9106 low-memory profile)
# Verified against when the user does not exist, so login timing doesn't reveal valid emails.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def password_needs_rehash(password_hash: str) -> bool:
    return _hasher.check_needs_rehash(password_hash)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def new_opaque_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


# --------------------------------------------------------------------------- JWT access tokens


@dataclass(frozen=True)
class AccessClaims:
    user_id: uuid.UUID
    org_id: uuid.UUID
    jti: str


def create_access_token(user_id: uuid.UUID, org_id: uuid.UUID) -> str:
    s = get_settings()
    now = datetime.now(UTC)
    payload = {
        "sub": str(user_id),
        "org": str(org_id),
        "typ": "access",
        "iat": int(now.timestamp()),
        "nbf": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=s.access_token_ttl_seconds)).timestamp()),
        "iss": "honeynest",
        "jti": secrets.token_hex(8),
    }
    return jwt.encode(payload, s.jwt_secret.get_secret_value(), algorithm=s.jwt_algorithm)


def decode_access_token(token: str) -> AccessClaims | None:
    s = get_settings()
    try:
        data = jwt.decode(
            token,
            s.jwt_secret.get_secret_value(),
            algorithms=[s.jwt_algorithm],  # pinned: never accept "none" / alg confusion
            issuer="honeynest",
            options={"require": ["exp", "iat", "sub", "org", "typ"]},
        )
        if data.get("typ") != "access":
            return None
        return AccessClaims(uuid.UUID(data["sub"]), uuid.UUID(data["org"]), str(data.get("jti")))
    except (jwt.PyJWTError, ValueError, KeyError):
        return None


# --------------------------------------------------------------------------- sensor credentials
#
# A sensor API key looks like ``hnk_<key_id>_<secret>``. ``key_id`` is public and stored in the DB;
# ``secret = HMAC(master_key, key_id)`` is never stored. Sensors sign each request body with the
# secret, so the secret never crosses the wire after the user copies it once.

SENSOR_KEY_PREFIX = "hnk_"


def _derive_sensor_secret(key_id: str) -> str:
    master = get_settings().sensor_secret_key.get_secret_value().encode()
    return hmac.new(master, f"sensor-key:v1:{key_id}".encode(), hashlib.sha256).hexdigest()


def new_sensor_credentials() -> tuple[str, str]:
    """Return ``(key_id, full_api_key)``."""
    key_id = secrets.token_hex(12)
    return key_id, f"{SENSOR_KEY_PREFIX}{key_id}_{_derive_sensor_secret(key_id)}"


def sensor_secret_for(key_id: str) -> bytes:
    return _derive_sensor_secret(key_id).encode()


def sign_payload(secret: bytes, timestamp: str, nonce: str, body: bytes) -> str:
    msg = timestamp.encode() + b"." + nonce.encode() + b"." + body
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())

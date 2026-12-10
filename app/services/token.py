import uuid
from datetime import datetime, timedelta, timezone
from typing import Any
import hashlib
import hmac

import jwt
from jwt.exceptions import InvalidTokenError

from app.config import settings

ALGORITHM = "HS256"

def create_access_token(data: dict[str, Any]) -> str:
    to_encode = data.copy()
    to_encode["type"] = "access"
    expire_at = datetime.now(timezone.utc) + timedelta(
        minutes = settings.ACCESS_TOKEN_EXPIRE_MINUTES
    )
    to_encode["exp"] = expire_at

    return jwt.encode(
        to_encode,
        settings.JWT_SECRET_KEY,
        algorithm=ALGORITHM
    )

import uuid
from datetime import datetime, timedelta, timezone

import jwt

from app.config import settings


def create_refresh_token(data: dict) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(
        days=settings.REFRESH_TOKEN_EXPIRE_DAYS
    )
    to_encode.update(
        {
            "exp": expire,
            "type": "refresh",
            "jti": str(uuid.uuid4()),
        }
    )
    return jwt.encode(
        to_encode,
        settings.JWT_SECRET_KEY,
        algorithm="HS256",
    )

def decode_token(token: str, expected_type: str | None = None) -> dict[str, Any]:
    payload = jwt.decode(
        token,
        settings.JWT_SECRET_KEY,
        algorithms=[ALGORITHM]
    )

    if expected_type is not None and payload.get("type") != expected_type:
        raise InvalidTokenError(f"Invalid token type: expected {expected_type}")

    return payload

def decode_access_token(token: str) -> dict[str, Any]:
    return decode_token(token, expected_type="access")

def hash_refresh_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()

def verify_refresh_token(token: str, token_hash: str) -> bool:
    computed_hash = hash_refresh_token(token)
    return hmac.compare_digest(computed_hash, token_hash)
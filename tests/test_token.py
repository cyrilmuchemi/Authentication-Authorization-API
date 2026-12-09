from datetime import datetime, timedelta, timezone

import jwt
from jwt.exceptions import InvalidTokenError
import pytest

from app.config import settings
from app.services.token import (
    ALGORITHM,
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_refresh_token,
    verify_refresh_token,
)


def test_access_token_contains_subject_and_type():
    token = create_access_token({"sub": "42"})
    payload = decode_token(token, expected_type="access")

    assert payload["sub"] == "42"
    assert payload["type"] == "access"
    assert "exp" in payload


def test_refresh_token_contains_subject_and_type():
    token = create_refresh_token({"sub": "42"})
    payload = decode_token(token, expected_type="refresh")

    assert payload["sub"] == "42"
    assert payload["type"] == "refresh"
    assert "exp" in payload


def test_access_token_expires_after_configured_minutes():
    before = datetime.now(timezone.utc)
    token = create_access_token({"sub": "7"})
    after = datetime.now(timezone.utc)

    decoded = jwt.decode(
        token,
        settings.JWT_SECRET_KEY,
        algorithms=[ALGORITHM],
    )
    exp_dt = datetime.fromtimestamp(decoded["exp"], tz=timezone.utc)

    expected_min = before + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    expected_max = after + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)

    assert expected_min - timedelta(seconds=1) <= exp_dt <= expected_max + timedelta(seconds=1)


def test_refresh_token_expires_after_configured_days():
    before = datetime.now(timezone.utc)
    token = create_refresh_token({"sub": "7"})
    after = datetime.now(timezone.utc)

    decoded = jwt.decode(
        token,
        settings.JWT_SECRET_KEY,
        algorithms=[ALGORITHM],
    )
    exp_dt = datetime.fromtimestamp(decoded["exp"], tz=timezone.utc)

    expected_min = before + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    expected_max = after + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)

    assert expected_min - timedelta(seconds=1) <= exp_dt <= expected_max + timedelta(seconds=1)


def test_refresh_token_hashing_is_consistent_and_distinct_for_different_tokens():
    token_a = create_refresh_token({"sub": "1"})
    token_b = create_refresh_token({"sub": "2"})

    hash_a1 = hash_refresh_token(token_a)
    hash_a2 = hash_refresh_token(token_a)
    hash_b = hash_refresh_token(token_b)

    assert isinstance(hash_a1, str)
    assert len(hash_a1) == 64
    assert hash_a1 == hash_a2
    assert hash_a1 != hash_b


def test_verify_refresh_token_succeeds_for_matching_token_and_fails_otherwise():
    raw_token = create_refresh_token({"sub": "10"})
    other_token = create_refresh_token({"sub": "11"})
    stored_hash = hash_refresh_token(raw_token)

    assert verify_refresh_token(raw_token, stored_hash) is True
    assert verify_refresh_token(other_token, stored_hash) is False
    assert verify_refresh_token("tampered-token", stored_hash) is False


def test_access_token_rejected_as_refresh_token_and_vice_versa():
    access_token = create_access_token({"sub": "99"})
    refresh_token = create_refresh_token({"sub": "99"})

    with pytest.raises(InvalidTokenError):
        decode_token(access_token, expected_type="refresh")

    with pytest.raises(InvalidTokenError):
        decode_token(refresh_token, expected_type="access")
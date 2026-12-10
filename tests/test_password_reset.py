from datetime import datetime, timedelta, timezone

from app.services.password_reset import (
    PASSWORD_RESET_EXPIRE_MINUTES,
    generate_password_reset_token,
    get_password_reset_expiry,
    hash_password_reset_token,
)


def test_generate_password_reset_token_properties():
    token_one = generate_password_reset_token()
    token_two = generate_password_reset_token()

    assert isinstance(token_one, str)
    assert isinstance(token_two, str)
    assert token_one != token_two
    assert len(token_one) >= 32
    assert len(token_two) >= 32


def test_hash_password_reset_token_behavior():
    raw_token = generate_password_reset_token()
    other_token = generate_password_reset_token()

    first_hash = hash_password_reset_token(raw_token)
    second_hash = hash_password_reset_token(raw_token)
    other_hash = hash_password_reset_token(other_token)

    assert isinstance(first_hash, str)
    assert len(first_hash) == 64
    assert first_hash == second_hash
    assert first_hash != other_hash
    assert first_hash != raw_token


def test_get_password_reset_expiry_is_utc_and_15_minutes_ahead():
    before = datetime.now(timezone.utc)
    expiry = get_password_reset_expiry()
    after = datetime.now(timezone.utc)

    assert expiry.tzinfo is not None
    assert expiry.utcoffset() == timedelta(0)

    expected_min = before + timedelta(minutes=PASSWORD_RESET_EXPIRE_MINUTES)
    expected_max = after + timedelta(minutes=PASSWORD_RESET_EXPIRE_MINUTES)
    assert expected_min <= expiry <= expected_max
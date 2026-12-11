from datetime import datetime, timedelta, timezone
import string

from app.services.email_verification import (
    EMAIL_VERIFICATION_EXPIRY_HOURS,
    generate_email_verification_token,
    get_email_verification_expiry,
    hash_email_verification_token,
)


def test_generate_email_verification_token_properties():
    token_one = generate_email_verification_token()
    token_two = generate_email_verification_token()

    assert isinstance(token_one, str)
    assert isinstance(token_two, str)
    assert len(token_one) >= 32
    assert len(token_two) >= 32
    assert token_one != token_two


def test_hash_email_verification_token_behavior():
    token_one = generate_email_verification_token()
    token_two = generate_email_verification_token()

    hash_one_a = hash_email_verification_token(token_one)
    hash_one_b = hash_email_verification_token(token_one)
    hash_two = hash_email_verification_token(token_two)

    assert isinstance(hash_one_a, str)
    assert len(hash_one_a) == 64
    assert all(ch in string.hexdigits for ch in hash_one_a)
    assert hash_one_a == hash_one_b
    assert hash_one_a != hash_two
    assert hash_one_a != token_one


def test_get_email_verification_expiry_is_utc_and_24_hours_ahead():
    before = datetime.now(timezone.utc)
    expiry = get_email_verification_expiry()
    after = datetime.now(timezone.utc)

    assert expiry.tzinfo is not None
    assert expiry.utcoffset() == timedelta(0)

    expected_min = before + timedelta(hours=EMAIL_VERIFICATION_EXPIRY_HOURS) - timedelta(seconds=2)
    expected_max = after + timedelta(hours=EMAIL_VERIFICATION_EXPIRY_HOURS) + timedelta(seconds=2)
    assert expected_min <= expiry <= expected_max
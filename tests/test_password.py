from app.services.password import hash_password, verify_password

def test_hash_password_produces_distinct_non_plaintext_hash():
    raw_password = "StrongPassword123!"
    hashed = hash_password(raw_password)

    assert isinstance(hashed, str)
    assert len(hashed) > 0
    assert hashed != raw_password

def test_verify_password_succeeds_for_matching_password():
    raw_password = "CorrectHorseBatteryStaple!"
    hashed = hash_password(raw_password)

    assert verify_password(raw_password, hashed) is True

def test_verify_password_fails_for_wrong_password():
    hashed = hash_password("OriginalSecret42")

    assert verify_password("WrongSecret42", hashed) is False

def test_hashing_same_password_twice_produces_different_salted_hashes():
    raw_password = "RepeatedPassword99#"
    first_hash = hash_password(raw_password)
    second_hash = hash_password(raw_password)

    assert first_hash != second_hash
    assert verify_password(raw_password, first_hash) is True
    assert verify_password(raw_password, second_hash) is True

from collections.abc import Generator
import jwt
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import Base, engine, get_db
from app.main import app
from app.models.password_reset_token import PasswordResetToken
from app.models.user import User
from app.routes.auth import GENERIC_FORGOT_PASSWORD_MESSAGE
from app.services.password import verify_password
from app.config import settings
from app.models.refresh_token import RefreshToken
from app.models.password_reset_token import PasswordResetToken
from app.services.token import verify_refresh_token, create_access_token, hash_refresh_token
from app.services.password_reset import (
    generate_password_reset_token,
    get_password_reset_expiry,
    hash_password_reset_token,
)


@pytest.fixture
def client() -> Generator[TestClient, None, None]:
    Base.metadata.create_all(bind=engine)
    connection = engine.connect()
    transaction = connection.begin()
    session = Session(bind=connection, join_transaction_mode="create_savepoint")

    def override_get_db() -> Generator[Session, None, None]:
        yield session

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()
        session.close()
        transaction.rollback()
        connection.close()


def test_register_user_success_and_password_hashed(client: TestClient):
    raw_password = "SecurePassword123!"
    response = client.post(
        "/auth/register",
        json={"email": "newuser@example.com", "password": raw_password},
    )

    assert response.status_code == 201
    data = response.json()
    assert isinstance(data["id"], int)
    assert data["email"] == "newuser@example.com"
    assert data["is_active"] is True
    assert "created_at" in data
    assert "hashed_password" not in data
    assert "password" not in data

    override_db = next(app.dependency_overrides[get_db]())
    db_user = override_db.scalar(
        select(User).where(User.email == "newuser@example.com")
    )
    assert db_user is not None
    assert db_user.hashed_password != raw_password
    assert verify_password(raw_password, db_user.hashed_password) is True


def test_register_invalid_email_returns_422(client: TestClient):
    response = client.post(
        "/auth/register",
        json={"email": "not-an-email", "password": "SecurePassword123!"},
    )

    assert response.status_code == 422


def test_register_short_password_returns_422(client: TestClient):
    response = client.post(
        "/auth/register",
        json={"email": "shortpw@example.com", "password": "short7!"},
    )

    assert response.status_code == 422


def test_register_duplicate_email_returns_409(client: TestClient):
    payload = {"email": "dupe@example.com", "password": "SecurePassword123!"}
    first = client.post("/auth/register", json=payload)
    assert first.status_code == 201

    second = client.post("/auth/register", json=payload)
    assert second.status_code == 409

def test_login_success_returns_valid_jwt_with_claims(client: TestClient):
    email = "loginuser@example.com"
    password = "StrongLoginPassword123!"

    register_res = client.post(
        "/auth/register",
        json={"email": email, "password": password},
    )
    assert register_res.status_code == 201
    user_id = register_res.json()["id"]

    login_res = client.post(
        "/auth/login",
        json={"email": email, "password": password},
    )
    assert login_res.status_code == 200

    body = login_res.json()
    assert body["token_type"] == "bearer"
    assert isinstance(body["access_token"], str)
    assert len(body["access_token"]) > 0

    decoded = jwt.decode(
        body["access_token"],
        settings.JWT_SECRET_KEY,
        algorithms=["HS256"],
    )
    assert decoded["sub"] == str(user_id)
    assert "exp" in decoded
    assert "password" not in decoded


def test_login_wrong_password_returns_401(client: TestClient):
    email = "wrongpw@example.com"
    client.post(
        "/auth/register",
        json={"email": email, "password": "CorrectPassword123!"},
    )

    response = client.post(
        "/auth/login",
        json={"email": email, "password": "IncorrectPassword123!"},
    )
    assert response.status_code == 401


def test_login_nonexistent_email_returns_401(client: TestClient):
    response = client.post(
        "/auth/login",
        json={"email": "doesnotexist@example.com", "password": "AnyPassword123!"},
    )
    assert response.status_code == 401

def test_login_success_returns_valid_token_pair(client: TestClient):
    email = "loginpair@example.com"
    password = "StrongLoginPassword123!"

    register_res = client.post(
        "/auth/register",
        json={"email": email, "password": password},
    )
    assert register_res.status_code == 201
    user_id = register_res.json()["id"]

    login_res = client.post(
        "/auth/login",
        json={"email": email, "password": password},
    )
    assert login_res.status_code == 200

    body = login_res.json()
    assert body["token_type"] == "bearer"
    assert isinstance(body["access_token"], str)
    assert isinstance(body["refresh_token"], str)
    assert len(body["access_token"]) > 0
    assert len(body["refresh_token"]) > 0

    decoded_access = jwt.decode(
        body["access_token"],
        settings.JWT_SECRET_KEY,
        algorithms=["HS256"],
    )
    decoded_refresh = jwt.decode(
        body["refresh_token"],
        settings.JWT_SECRET_KEY,
        algorithms=["HS256"],
    )

    assert decoded_access["sub"] == str(user_id)
    assert decoded_refresh["sub"] == str(user_id)
    assert decoded_access["type"] == "access"
    assert decoded_refresh["type"] == "refresh"
    assert "exp" in decoded_access
    assert "exp" in decoded_refresh
    assert "password" not in decoded_access
    assert "password" not in decoded_refresh

    me_with_refresh = client.get(
        "/auth/me",
        headers={"Authorization": f"Bearer {body['refresh_token']}"},
    )
    assert me_with_refresh.status_code == 401
    assert me_with_refresh.headers["www-authenticate"] == "Bearer"

def test_login_persists_hashed_refresh_token_record(client: TestClient):
    email = "persistedrefresh@example.com"
    password = "StrongLoginPassword123!"

    register_res = client.post(
        "/auth/register",
        json={"email": email, "password": password},
    )
    assert register_res.status_code == 201
    user_id = register_res.json()["id"]

    before_login = datetime.now(timezone.utc)
    login_res = client.post(
        "/auth/login",
        json={"email": email, "password": password},
    )
    after_login = datetime.now(timezone.utc)
    assert login_res.status_code == 200

    raw_refresh_token = login_res.json()["refresh_token"]

    override_db = next(app.dependency_overrides[get_db]())
    stored_token = override_db.scalar(
        select(RefreshToken).where(RefreshToken.user_id == user_id)
    )

    assert stored_token is not None
    assert stored_token.user_id == user_id
    assert stored_token.token_hash != raw_refresh_token
    assert verify_refresh_token(raw_refresh_token, stored_token.token_hash) is True
    assert stored_token.revoked is False
    assert stored_token.created_at is not None

    expected_min = before_login + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    expected_max = after_login + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    expires_at = stored_token.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)

    assert expected_min - timedelta(seconds=2) <= expires_at <= expected_max + timedelta(seconds=2)

def test_get_me_without_token_returns_401(client: TestClient):
    response = client.get("/auth/me")
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


def test_get_me_with_malformed_token_returns_401(client: TestClient):
    response = client.get(
        "/auth/me",
        headers={"Authorization": "Bearer not.a.valid.jwt"},
    )
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


def test_get_me_with_expired_token_returns_401(client: TestClient):
    email = "expired@example.com"
    password = "SecurePassword123!"
    reg_res = client.post(
        "/auth/register",
        json={"email": email, "password": password},
    )
    assert reg_res.status_code == 201
    user_id = reg_res.json()["id"]

    expired_payload = {
        "sub": str(user_id),
        "exp": datetime.now(timezone.utc) - timedelta(minutes=5),
    }
    expired_token = jwt.encode(
        expired_payload,
        settings.JWT_SECRET_KEY,
        algorithm="HS256",
    )

    response = client.get(
        "/auth/me",
        headers={"Authorization": f"Bearer {expired_token}"},
    )
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


def test_get_me_with_valid_token_returns_current_user(client: TestClient):
    email = "currentuser@example.com"
    password = "SecurePassword123!"
    reg_res = client.post(
        "/auth/register",
        json={"email": email, "password": password},
    )
    assert reg_res.status_code == 201
    registered_user = reg_res.json()

    login_res = client.post(
        "/auth/login",
        json={"email": email, "password": password},
    )
    assert login_res.status_code == 200
    token = login_res.json()["access_token"]

    me_res = client.get(
        "/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert me_res.status_code == 200
    me_data = me_res.json()
    assert me_data["id"] == registered_user["id"]
    assert me_data["email"] == email
    assert me_data["is_active"] is True
    assert "hashed_password" not in me_data


def test_get_me_inactive_user_returns_401(client: TestClient):
    email = "inactive@example.com"
    password = "SecurePassword123!"
    reg_res = client.post(
        "/auth/register",
        json={"email": email, "password": password},
    )
    assert reg_res.status_code == 201
    user_id = reg_res.json()["id"]

    login_res = client.post(
        "/auth/login",
        json={"email": email, "password": password},
    )
    assert login_res.status_code == 200
    token = login_res.json()["access_token"]

    override_db = next(app.dependency_overrides[get_db]())
    db_user = override_db.scalar(select(User).where(User.id == user_id))
    assert db_user is not None
    db_user.is_active = False
    override_db.flush()

    me_res = client.get(
        "/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert me_res.status_code == 401
    assert me_res.headers["www-authenticate"] == "Bearer"

def test_register_defaults_role_to_user_and_ignores_role_input(client: TestClient):
    response = client.post(
        "/auth/register",
        json={
            "email": "rolecheck@example.com",
            "password": "SecurePassword123!",
            "role": "admin",
        },
    )
    assert response.status_code == 201

    user_id = response.json()["id"]
    override_db = next(app.dependency_overrides[get_db]())
    db_user = override_db.scalar(select(User).where(User.id == user_id))
    assert db_user is not None
    assert db_user.role == "user"


def test_admin_endpoint_rejects_unauthenticated_request_with_401(client: TestClient):
    response = client.get("/auth/admin")
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


def test_admin_endpoint_rejects_normal_user_with_403(client: TestClient):
    email = "normaluser@example.com"
    password = "SecurePassword123!"
    reg_res = client.post(
        "/auth/register",
        json={"email": email, "password": password},
    )
    assert reg_res.status_code == 201

    login_res = client.post(
        "/auth/login",
        json={"email": email, "password": password},
    )
    assert login_res.status_code == 200
    token = login_res.json()["access_token"]

    admin_res = client.get(
        "/auth/admin",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert admin_res.status_code == 403


def test_admin_endpoint_allows_admin_user_with_200(client: TestClient):
    email = "adminuser@example.com"
    password = "SecurePassword123!"
    reg_res = client.post(
        "/auth/register",
        json={"email": email, "password": password},
    )
    assert reg_res.status_code == 201
    user_id = reg_res.json()["id"]

    override_db = next(app.dependency_overrides[get_db]())
    db_user = override_db.scalar(select(User).where(User.id == user_id))
    assert db_user is not None
    db_user.role = "admin"
    override_db.flush()

    login_res = client.post(
        "/auth/login",
        json={"email": email, "password": password},
    )
    assert login_res.status_code == 200
    token = login_res.json()["access_token"]

    admin_res = client.get(
        "/auth/admin",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert admin_res.status_code == 200
    assert admin_res.json()["admin_id"] == user_id
    assert "message" in admin_res.json()

def _register_and_login(client: TestClient, email: str, password: str = "StrongPass123!") -> tuple[int, dict]:
    reg_res = client.post("/auth/register", json={"email": email, "password": password})
    assert reg_res.status_code == 201
    user_id = reg_res.json()["id"]

    login_res = client.post("/auth/login", json={"email": email, "password": password})
    assert login_res.status_code == 200
    return user_id, login_res.json()


def test_refresh_valid_token_returns_new_access_token_with_access_type(client: TestClient):
    user_id, tokens = _register_and_login(client, "refresh_valid@example.com")

    res = client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert res.status_code == 200

    body = res.json()
    assert body["token_type"] == "bearer"
    assert isinstance(body["access_token"], str)
    assert len(body["access_token"]) > 0

    decoded = jwt.decode(body["access_token"], settings.JWT_SECRET_KEY, algorithms=["HS256"])
    assert decoded["sub"] == str(user_id)
    assert decoded["type"] == "access"
    assert "exp" in decoded


def test_refresh_rejects_access_token(client: TestClient):
    _, tokens = _register_and_login(client, "refresh_access_type@example.com")

    res = client.post("/auth/refresh", json={"refresh_token": tokens["access_token"]})
    assert res.status_code == 401


def test_refresh_rejects_expired_refresh_token(client: TestClient):
    expired_refresh = jwt.encode(
        {
            "sub": "1",
            "type": "refresh",
            "exp": datetime.now(timezone.utc) - timedelta(minutes=5),
        },
        settings.JWT_SECRET_KEY,
        algorithm="HS256",
    )

    res = client.post("/auth/refresh", json={"refresh_token": expired_refresh})
    assert res.status_code == 401


def test_refresh_rejects_malformed_token(client: TestClient):
    res = client.post("/auth/refresh", json={"refresh_token": "not.a.valid.jwt"})
    assert res.status_code == 401


def test_refresh_rejects_revoked_token(client: TestClient):
    _, tokens = _register_and_login(client, "refresh_revoked@example.com")

    override_db = next(app.dependency_overrides[get_db]())
    token_hash = hash_refresh_token(tokens["refresh_token"])
    record = override_db.scalar(select(RefreshToken).where(RefreshToken.token_hash == token_hash))
    assert record is not None
    record.revoked = True
    override_db.commit()

    res = client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert res.status_code == 401


def test_refresh_rejects_token_without_database_record(client: TestClient):
    user_id, _ = _register_and_login(client, "refresh_unpersisted@example.com")

    unpersisted_refresh = jwt.encode(
        {
            "sub": str(user_id),
            "type": "refresh",
            "jti": "unpersisted-test-token-id",
            "exp": datetime.now(timezone.utc) + timedelta(days=30),
        },
        settings.JWT_SECRET_KEY,
        algorithm="HS256",
    )

    override_db = next(app.dependency_overrides[get_db]())
    assert (
        override_db.scalar(
            select(RefreshToken).where(
                RefreshToken.token_hash == hash_refresh_token(unpersisted_refresh)
            )
        )
        is None
    )

    res = client.post("/auth/refresh", json={"refresh_token": unpersisted_refresh})
    assert res.status_code == 401


def test_refresh_rejects_inactive_user_token(client: TestClient):
    user_id, tokens = _register_and_login(client, "refresh_inactive@example.com")

    override_db = next(app.dependency_overrides[get_db]())
    user = override_db.scalar(select(User).where(User.id == user_id))
    assert user is not None
    user.is_active = False
    override_db.commit()

    res = client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert res.status_code == 401

def test_refresh_rejects_expired_database_record(client: TestClient):
    _, tokens = _register_and_login(client, "refresh_expired_db@example.com")
    refresh_token = tokens["refresh_token"]

    decoded = jwt.decode(
        refresh_token,
        settings.JWT_SECRET_KEY,
        algorithms=["HS256"],
    )
    assert decoded["type"] == "refresh"
    exp_dt = datetime.fromtimestamp(decoded["exp"], tz=timezone.utc)
    assert exp_dt > datetime.now(timezone.utc)

    override_db = next(app.dependency_overrides[get_db]())
    token_hash = hash_refresh_token(refresh_token)
    record = override_db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == token_hash)
    )
    assert record is not None
    assert record.revoked is False

    record.expires_at = datetime.now(timezone.utc) - timedelta(hours=1)
    override_db.commit()

    res = client.post("/auth/refresh", json={"refresh_token": refresh_token})
    assert res.status_code == 401

def test_refresh_rotates_tokens_and_revokes_old_record(client: TestClient):
    user_id, initial_tokens = _register_and_login(client, "rotate_success@example.com")
    old_refresh_token = initial_tokens["refresh_token"]
    old_hash = hash_refresh_token(old_refresh_token)

    rotate_res = client.post(
        "/auth/refresh",
        json={"refresh_token": old_refresh_token},
    )
    assert rotate_res.status_code == 200

    rotated = rotate_res.json()
    assert rotated["token_type"] == "bearer"
    assert isinstance(rotated["access_token"], str)
    assert isinstance(rotated["refresh_token"], str)
    assert rotated["refresh_token"] != old_refresh_token

    decoded_access = jwt.decode(
        rotated["access_token"],
        settings.JWT_SECRET_KEY,
        algorithms=["HS256"],
    )
    decoded_refresh = jwt.decode(
        rotated["refresh_token"],
        settings.JWT_SECRET_KEY,
        algorithms=["HS256"],
    )
    assert decoded_access["sub"] == str(user_id)
    assert decoded_access["type"] == "access"
    assert decoded_refresh["sub"] == str(user_id)
    assert decoded_refresh["type"] == "refresh"

    override_db = next(app.dependency_overrides[get_db]())
    old_record = override_db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == old_hash)
    )
    assert old_record is not None
    assert old_record.revoked is True

    new_hash = hash_refresh_token(rotated["refresh_token"])
    new_record = override_db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == new_hash)
    )
    assert new_record is not None
    assert new_record.user_id == user_id
    assert new_record.revoked is False


def test_refresh_reusing_old_token_returns_401_and_new_token_succeeds(client: TestClient):
    _, initial_tokens = _register_and_login(client, "rotate_reuse@example.com")
    old_refresh_token = initial_tokens["refresh_token"]

    first_rotation = client.post(
        "/auth/refresh",
        json={"refresh_token": old_refresh_token},
    )
    assert first_rotation.status_code == 200
    new_refresh_token = first_rotation.json()["refresh_token"]

    reuse_old_res = client.post(
        "/auth/refresh",
        json={"refresh_token": old_refresh_token},
    )
    assert reuse_old_res.status_code == 401

    use_new_res = client.post(
        "/auth/refresh",
        json={"refresh_token": new_refresh_token},
    )
    assert use_new_res.status_code == 200
    assert use_new_res.json()["token_type"] == "bearer"
    assert isinstance(use_new_res.json()["access_token"], str)

def test_logout_revokes_token_and_blocks_reuse(client: TestClient):
    _, tokens = _register_and_login(client, "logout_success@example.com")
    refresh_token = tokens["refresh_token"]
    access_token = tokens["access_token"]
    token_hash = hash_refresh_token(refresh_token)

    logout_res = client.post(
        "/auth/logout",
        json={"refresh_token": refresh_token},
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert logout_res.status_code == 200

    override_db = next(app.dependency_overrides[get_db]())
    record = override_db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == token_hash)
    )
    assert record is not None
    assert record.revoked is True

    refresh_after_logout = client.post(
        "/auth/refresh",
        json={"refresh_token": refresh_token},
    )
    assert refresh_after_logout.status_code == 401


def test_logout_rejects_malformed_token(client: TestClient):
    _, tokens = _register_and_login(client, "logout_malformed@example.com")

    res = client.post(
        "/auth/logout",
        json={"refresh_token": "not.a.valid.jwt"},
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert res.status_code == 401


def test_logout_rejects_access_token(client: TestClient):
    _, tokens = _register_and_login(client, "logout_access@example.com")

    res = client.post(
        "/auth/logout",
        json={"refresh_token": tokens["access_token"]},
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert res.status_code == 401


def test_logout_rejects_expired_refresh_token(client: TestClient):
    user_id, tokens = _register_and_login(client, "logout_expired@example.com")
    expired_refresh = jwt.encode(
        {
            "sub": str(user_id),
            "type": "refresh",
            "jti": "logout-expired-token",
            "exp": datetime.now(timezone.utc) - timedelta(minutes=5),
        },
        settings.JWT_SECRET_KEY,
        algorithm="HS256",
    )

    res = client.post(
        "/auth/logout",
        json={"refresh_token": expired_refresh},
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert res.status_code == 401


def test_logout_rejects_token_without_database_record(client: TestClient):
    user_id, tokens = _register_and_login(client, "logout_missing_db@example.com")
    unpersisted_refresh = jwt.encode(
        {
            "sub": str(user_id),
            "type": "refresh",
            "jti": "logout-unpersisted-token",
            "exp": datetime.now(timezone.utc) + timedelta(days=30),
        },
        settings.JWT_SECRET_KEY,
        algorithm="HS256",
    )

    res = client.post(
        "/auth/logout",
        json={"refresh_token": unpersisted_refresh},
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert res.status_code == 401

def test_logout_rejects_already_revoked_token(client: TestClient):
    _, tokens = _register_and_login(client, "logout_already_revoked@example.com")
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}

    first_logout = client.post(
        "/auth/logout",
        json={"refresh_token": tokens["refresh_token"]},
        headers=headers,
    )
    assert first_logout.status_code == 200

    second_logout = client.post(
        "/auth/logout",
        json={"refresh_token": tokens["refresh_token"]},
        headers=headers,
    )
    assert second_logout.status_code == 401

def test_logout_rejects_another_users_refresh_token(client: TestClient):
    _, user_a_tokens = _register_and_login(client, "logout_user_a@example.com")
    _, user_b_tokens = _register_and_login(client, "logout_user_b@example.com")

    token_hash = hash_refresh_token(user_a_tokens["refresh_token"])

    res = client.post(
        "/auth/logout",
        json={"refresh_token": user_a_tokens["refresh_token"]},
        headers={"Authorization": f"Bearer {user_b_tokens['access_token']}"},
    )
    assert res.status_code == 401

    override_db = next(app.dependency_overrides[get_db]())
    record = override_db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == token_hash)
    )
    assert record is not None
    assert record.revoked is False

def _create_refresh_session_record(
    db: Session,
    user_id: int,
    jti: str,
    revoked: bool = False,
) -> tuple[str, RefreshToken]:
    raw_token = jwt.encode(
        {
            "sub": str(user_id),
            "type": "refresh",
            "jti": jti,
            "exp": datetime.now(timezone.utc) + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
        },
        settings.JWT_SECRET_KEY,
        algorithm="HS256",
    )
    record = RefreshToken(
        user_id=user_id,
        token_hash=hash_refresh_token(raw_token),
        expires_at=datetime.now(timezone.utc) + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
        revoked=revoked,
    )
    db.add(record)
    db.flush()
    return raw_token, record

def test_logout_all_revokes_active_sessions_and_blocks_refresh(client: TestClient):
    user_id, initial_tokens = _register_and_login(client, "logout_all_active@example.com")
    override_db = next(app.dependency_overrides[get_db]())

    token_2, _ = _create_refresh_session_record(override_db, user_id, "session-2", revoked=False)
    token_3, _ = _create_refresh_session_record(override_db, user_id, "session-3", revoked=False)
    pre_revoked_token, _ = _create_refresh_session_record(override_db, user_id, "session-already-revoked", revoked=True)
    override_db.commit()

    headers = {"Authorization": f"Bearer {initial_tokens['access_token']}"}
    res = client.post("/auth/logout-all", headers=headers)
    assert res.status_code == 200
    assert res.json() == {
        "message": "All sessions logged out successfully",
        "sessions_revoked": 3,
    }

    records = override_db.scalars(
        select(RefreshToken).where(RefreshToken.user_id == user_id)
    ).all()
    assert len(records) == 4
    assert all(r.revoked is True for r in records)

    for tok in (initial_tokens["refresh_token"], token_2, token_3, pre_revoked_token):
        refresh_res = client.post("/auth/refresh", json={"refresh_token": tok})
        assert refresh_res.status_code == 401

    second_logout_all = client.post("/auth/logout-all", headers=headers)
    assert second_logout_all.status_code == 200
    assert second_logout_all.json()["sessions_revoked"] == 0

def test_logout_all_with_no_active_sessions_returns_zero(client: TestClient):
    user_id, tokens = _register_and_login(client, "logout_all_none@example.com")
    override_db = next(app.dependency_overrides[get_db]())

    existing = override_db.scalars(
        select(RefreshToken).where(RefreshToken.user_id == user_id)
    ).all()
    for rec in existing:
        rec.revoked = True
    override_db.commit()

    res = client.post(
        "/auth/logout-all",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert res.status_code == 200
    assert res.json() == {
        "message": "All sessions logged out successfully",
        "sessions_revoked": 0,
    }

def test_logout_all_does_not_revoke_other_users_sessions(client: TestClient):
    user_a_id, user_a_tokens = _register_and_login(client, "logout_all_user_a@example.com")
    user_b_id, user_b_tokens = _register_and_login(client, "logout_all_user_b@example.com")

    res = client.post(
        "/auth/logout-all",
        headers={"Authorization": f"Bearer {user_a_tokens['access_token']}"},
    )
    assert res.status_code == 200
    assert res.json()["sessions_revoked"] == 1

    override_db = next(app.dependency_overrides[get_db]())
    user_a_records = override_db.scalars(
        select(RefreshToken).where(RefreshToken.user_id == user_a_id)
    ).all()
    assert all(r.revoked is True for r in user_a_records)

    user_b_records = override_db.scalars(
        select(RefreshToken).where(RefreshToken.user_id == user_b_id)
    ).all()
    assert len(user_b_records) == 1
    assert user_b_records[0].revoked is False

    refresh_b_res = client.post(
        "/auth/refresh",
        json={"refresh_token": user_b_tokens["refresh_token"]},
    )
    assert refresh_b_res.status_code == 200

def test_logout_all_rejects_unauthenticated_request_with_401(client: TestClient):
    res = client.post("/auth/logout-all")
    assert res.status_code == 401

def test_change_password_success_revokes_tokens_and_updates_login(client: TestClient):
    old_password = "OldPassword123!"
    new_password = "NewPassword456!"
    user_id, initial_tokens = _register_and_login(
        client,
        "changepw_success@example.com",
        password=old_password,
    )

    override_db = next(app.dependency_overrides[get_db]())
    second_refresh_token, _ = _create_refresh_session_record(
        override_db,
        user_id,
        "changepw-extra-session",
        revoked=False,
    )
    override_db.commit()

    res = client.post(
        "/auth/change-password",
        json={"current_password": old_password, "new_password": new_password},
        headers={"Authorization": f"Bearer {initial_tokens['access_token']}"},
    )
    assert res.status_code == 200

    records = override_db.scalars(
        select(RefreshToken).where(RefreshToken.user_id == user_id)
    ).all()
    assert len(records) == 2
    assert all(r.revoked is True for r in records)

    for old_rt in (initial_tokens["refresh_token"], second_refresh_token):
        refresh_res = client.post("/auth/refresh", json={"refresh_token": old_rt})
        assert refresh_res.status_code == 401

    old_login_res = client.post(
        "/auth/login",
        json={"email": "changepw_success@example.com", "password": old_password},
    )
    assert old_login_res.status_code == 401

    new_login_res = client.post(
        "/auth/login",
        json={"email": "changepw_success@example.com", "password": new_password},
    )
    assert new_login_res.status_code == 200


def test_change_password_rejects_incorrect_current_password_with_400(client: TestClient):
    _, tokens = _register_and_login(
        client,
        "changepw_wrong_curr@example.com",
        password="ValidPassword123!",
    )

    res = client.post(
        "/auth/change-password",
        json={"current_password": "WrongPassword123!", "new_password": "NewPassword456!"},
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert res.status_code == 400


def test_change_password_rejects_short_new_password_with_422(client: TestClient):
    _, tokens = _register_and_login(
        client,
        "changepw_short_new@example.com",
        password="ValidPassword123!",
    )

    res = client.post(
        "/auth/change-password",
        json={"current_password": "ValidPassword123!", "new_password": "short7!"},
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert res.status_code == 422


def test_change_password_rejects_same_password_with_400(client: TestClient):
    password = "SamePassword123!"
    _, tokens = _register_and_login(
        client,
        "changepw_same@example.com",
        password=password,
    )

    res = client.post(
        "/auth/change-password",
        json={"current_password": password, "new_password": password},
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert res.status_code == 400


def test_change_password_rejects_unauthenticated_with_401(client: TestClient):
    res = client.post(
        "/auth/change-password",
        json={"current_password": "ValidPassword123!", "new_password": "NewPassword456!"},
    )
    assert res.status_code == 401

def test_forgot_password_existing_active_user_creates_hashed_token_with_15m_expiry(
    client: TestClient,
):
    email = "forgot_active@example.com"
    password = "StrongPassword123!"
    reg_res = client.post("/auth/register", json={"email": email, "password": password})
    assert reg_res.status_code == 201
    user_id = reg_res.json()["id"]

    before = datetime.now(timezone.utc)
    res = client.post("/auth/forgot-password", json={"email": email})
    after = datetime.now(timezone.utc)

    assert res.status_code == 200
    body = res.json()
    assert body == {"message": GENERIC_FORGOT_PASSWORD_MESSAGE}
    assert "token" not in body
    assert "reset_token" not in body

    override_db = next(app.dependency_overrides[get_db]())
    records = override_db.scalars(
        select(PasswordResetToken).where(PasswordResetToken.user_id == user_id)
    ).all()
    assert len(records) == 1

    record = records[0]
    assert record.used is False
    assert isinstance(record.token_hash, str)
    assert len(record.token_hash) == 64

    expires_at = record.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)

    min_exp = before + timedelta(minutes=15) - timedelta(seconds=2)
    max_exp = after + timedelta(minutes=15) + timedelta(seconds=2)
    assert min_exp <= expires_at <= max_exp


def test_forgot_password_nonexistent_email_returns_generic_response_without_record(
    client: TestClient,
):
    res = client.post(
        "/auth/forgot-password",
        json={"email": "does_not_exist_anywhere@example.com"},
    )
    assert res.status_code == 200
    assert res.json() == {"message": GENERIC_FORGOT_PASSWORD_MESSAGE}

    override_db = next(app.dependency_overrides[get_db]())
    all_tokens = override_db.scalars(select(PasswordResetToken)).all()
    assert all_tokens == []


def test_forgot_password_inactive_user_returns_generic_response_without_record(
    client: TestClient,
):
    email = "forgot_inactive@example.com"
    password = "StrongPassword123!"
    reg_res = client.post("/auth/register", json={"email": email, "password": password})
    assert reg_res.status_code == 201
    user_id = reg_res.json()["id"]

    override_db = next(app.dependency_overrides[get_db]())
    user = override_db.scalar(select(User).where(User.id == user_id))
    assert user is not None
    user.is_active = False
    override_db.commit()

    res = client.post("/auth/forgot-password", json={"email": email})
    assert res.status_code == 200
    assert res.json() == {"message": GENERIC_FORGOT_PASSWORD_MESSAGE}

    records = override_db.scalars(
        select(PasswordResetToken).where(PasswordResetToken.user_id == user_id)
    ).all()
    assert records == []

def test_forgot_password_invalid_email_returns_422(client: TestClient):
    res = client.post("/auth/forgot-password", json={"email": "not-an-email"})
    assert res.status_code == 422


def test_forgot_password_repeated_requests_invalidate_previous_and_keep_latest_unused(
    client: TestClient,
):
    email = "forgot_repeat@example.com"
    password = "StrongPassword123!"
    reg_res = client.post("/auth/register", json={"email": email, "password": password})
    assert reg_res.status_code == 201
    user_id = reg_res.json()["id"]

    first_res = client.post("/auth/forgot-password", json={"email": email})
    assert first_res.status_code == 200
    assert first_res.json() == {"message": GENERIC_FORGOT_PASSWORD_MESSAGE}

    second_res = client.post("/auth/forgot-password", json={"email": email})
    assert second_res.status_code == 200
    assert second_res.json() == {"message": GENERIC_FORGOT_PASSWORD_MESSAGE}

    override_db = next(app.dependency_overrides[get_db]())
    records = override_db.scalars(
        select(PasswordResetToken)
        .where(PasswordResetToken.user_id == user_id)
        .order_by(PasswordResetToken.id.asc())
    ).all()

    assert len(records) == 2
    first_record, second_record = records[0], records[1]

    assert first_record.used is True
    assert second_record.used is False
    assert first_record.token_hash != second_record.token_hash

def test_reset_password_success_updates_password_consumes_token_and_revokes_sessions(
    client: TestClient,
):
    email = "reset_success@example.com"
    old_password = "OldPassword123!"
    new_password = "NewResetPassword456!"

    user_id, initial_tokens = _register_and_login(
        client,
        email,
        password=old_password,
    )
    override_db = next(app.dependency_overrides[get_db]())
    extra_refresh_token, _ = _create_refresh_session_record(
        override_db,
        user_id,
        "reset-extra-session",
        revoked=False,
    )

    raw_token = generate_password_reset_token()
    reset_record = PasswordResetToken(
        user_id=user_id,
        token_hash=hash_password_reset_token(raw_token),
        expires_at=get_password_reset_expiry(),
        used=False,
    )
    override_db.add(reset_record)
    override_db.commit()

    res = client.post(
        "/auth/reset-password",
        json={"token": raw_token, "new_password": new_password},
    )
    assert res.status_code == 200

    override_db.expire_all()
    updated_record = override_db.scalar(
        select(PasswordResetToken).where(PasswordResetToken.id == reset_record.id)
    )
    assert updated_record is not None
    assert updated_record.used is True

    refresh_records = override_db.scalars(
        select(RefreshToken).where(RefreshToken.user_id == user_id)
    ).all()
    assert len(refresh_records) == 2
    assert all(r.revoked is True for r in refresh_records)

    for rt in (initial_tokens["refresh_token"], extra_refresh_token):
        refresh_res = client.post("/auth/refresh", json={"refresh_token": rt})
        assert refresh_res.status_code == 401

    old_login = client.post("/auth/login", json={"email": email, "password": old_password})
    assert old_login.status_code == 401

    new_login = client.post("/auth/login", json={"email": email, "password": new_password})
    assert new_login.status_code == 200


def test_reset_password_rejects_reused_already_used_expired_and_invalid_tokens(
    client: TestClient,
):
    email = "reset_invalid_cases@example.com"
    password = "InitialPassword123!"
    user_id, _ = _register_and_login(client, email, password=password)
    override_db = next(app.dependency_overrides[get_db]())

    # 1. Valid token used once, then reused
    reusable_raw = generate_password_reset_token()
    override_db.add(
        PasswordResetToken(
            user_id=user_id,
            token_hash=hash_password_reset_token(reusable_raw),
            expires_at=get_password_reset_expiry(),
            used=False,
        )
    )

    # 2. Already-used token
    already_used_raw = generate_password_reset_token()
    override_db.add(
        PasswordResetToken(
            user_id=user_id,
            token_hash=hash_password_reset_token(already_used_raw),
            expires_at=get_password_reset_expiry(),
            used=True,
        )
    )

    # 3. Expired token
    expired_raw = generate_password_reset_token()
    override_db.add(
        PasswordResetToken(
            user_id=user_id,
            token_hash=hash_password_reset_token(expired_raw),
            expires_at=datetime.now(timezone.utc) - timedelta(minutes=1),
            used=False,
        )
    )
    override_db.commit()

    first_use = client.post(
        "/auth/reset-password",
        json={"token": reusable_raw, "new_password": "UpdatedPassword123!"},
    )
    assert first_use.status_code == 200

    reuse_res = client.post(
        "/auth/reset-password",
        json={"token": reusable_raw, "new_password": "AnotherPassword123!"},
    )
    assert reuse_res.status_code in (400, 401)

    used_res = client.post(
        "/auth/reset-password",
        json={"token": already_used_raw, "new_password": "AnotherPassword123!"},
    )
    assert used_res.status_code in (400, 401)

    expired_res = client.post(
        "/auth/reset-password",
        json={"token": expired_raw, "new_password": "AnotherPassword123!"},
    )
    assert expired_res.status_code in (400, 401)

    invalid_res = client.post(
        "/auth/reset-password",
        json={"token": "completely-bogus-reset-token", "new_password": "AnotherPassword123!"},
    )
    assert invalid_res.status_code in (400, 401)


def test_reset_password_rejects_inactive_user(client: TestClient):
    email = "reset_inactive@example.com"
    password = "ActivePassword123!"
    user_id, _ = _register_and_login(client, email, password=password)
    override_db = next(app.dependency_overrides[get_db]())

    user = override_db.scalar(select(User).where(User.id == user_id))
    assert user is not None
    user.is_active = False

    raw_token = generate_password_reset_token()
    override_db.add(
        PasswordResetToken(
            user_id=user_id,
            token_hash=hash_password_reset_token(raw_token),
            expires_at=get_password_reset_expiry(),
            used=False,
        )
    )
    override_db.commit()

    res = client.post(
        "/auth/reset-password",
        json={"token": raw_token, "new_password": "NewPassword123!"},
    )
    assert res.status_code in (400, 401)


def test_reset_password_validation_errors_return_422(client: TestClient):
    short_pw_res = client.post(
        "/auth/reset-password",
        json={"token": "some-token", "new_password": "short7!"},
    )
    assert short_pw_res.status_code == 422

    missing_token_res = client.post(
        "/auth/reset-password",
        json={"new_password": "ValidNewPassword123!"},
    )
    assert missing_token_res.status_code == 422


def test_reset_password_rolls_back_all_changes_on_commit_failure(
    client: TestClient,
    monkeypatch,
):
    email = "reset_rollback@example.com"
    old_password = "OriginalPassword123!"
    new_password = "FailedResetPassword456!"

    user_id, _ = _register_and_login(client, email, password=old_password)
    override_db = next(app.dependency_overrides[get_db]())

    user = override_db.scalar(select(User).where(User.id == user_id))
    assert user is not None
    original_hash = user.hashed_password

    raw_token = generate_password_reset_token()
    reset_record = PasswordResetToken(
        user_id=user_id,
        token_hash=hash_password_reset_token(raw_token),
        expires_at=get_password_reset_expiry(),
        used=False,
    )
    override_db.add(reset_record)
    override_db.commit()

    def failing_commit():
        raise RuntimeError("Simulated database commit failure")

    monkeypatch.setattr(override_db, "commit", failing_commit)

    with pytest.raises(RuntimeError, match="Simulated database commit failure"):
        client.post(
            "/auth/reset-password",
            json={"token": raw_token, "new_password": new_password},
        )

    override_db.expire_all()
    refreshed_user = override_db.scalar(select(User).where(User.id == user_id))
    refreshed_reset = override_db.scalar(
        select(PasswordResetToken).where(PasswordResetToken.id == reset_record.id)
    )
    refreshed_tokens = override_db.scalars(
        select(RefreshToken).where(RefreshToken.user_id == user_id)
    ).all()

    assert refreshed_user is not None
    assert refreshed_user.hashed_password == original_hash
    assert refreshed_reset is not None
    assert refreshed_reset.used is False
    assert all(rt.revoked is False for rt in refreshed_tokens)
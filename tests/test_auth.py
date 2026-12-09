from collections.abc import Generator
import jwt
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import Base, engine, get_db
from app.main import app
from app.models.user import User
from app.services.password import verify_password
from app.config import settings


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
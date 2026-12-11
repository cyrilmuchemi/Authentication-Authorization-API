from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
import pytest

from app.database import Base, get_db
from app.main import app
from app.models.email_verification_token import EmailVerificationToken
from app.models.user import User
from app.services.email_verification import (
    get_email_verification_expiry,
    hash_email_verification_token,
)
from app.services.email_verification_service import create_email_verification_token
from app.services.password import hash_password


@pytest.fixture
def db_session() -> Session:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    Base.metadata.create_all(bind=engine)
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture
def client(db_session: Session) -> TestClient:
    def _override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


def _create_user(
    db: Session,
    email: str = "user@example.com",
    password: str = "StrongPassword123!",
    is_active: bool = True,
    is_verified: bool = False,
) -> User:
    user = User(
        email=email,
        hashed_password=hash_password(password),
        role="user",
        is_active=is_active,
        is_verified=is_verified,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def _login_headers(client: TestClient, email: str, password: str) -> dict[str, str]:
    response = client.post(
        "/auth/login",
        json={"email": email, "password": password},
    )
    assert response.status_code == 200
    token = response.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_request_verification_unauthenticated_returns_401(client: TestClient):
    response = client.post("/auth/verify-email/request")
    assert response.status_code == 401


def test_request_verification_already_verified_user_rejected(
    client: TestClient,
    db_session: Session,
):
    password = "StrongPassword123!"
    user = _create_user(
        db_session,
        email="verified@example.com",
        password=password,
        is_verified=True,
    )
    headers = _login_headers(client, user.email, password)

    response = client.post("/auth/verify-email/request", headers=headers)
    assert response.status_code == 400


def test_request_verification_unverified_user_succeeds_without_exposing_token(
    client: TestClient,
    db_session: Session,
):
    password = "StrongPassword123!"
    user = _create_user(
        db_session,
        email="unverified@example.com",
        password=password,
        is_verified=False,
    )
    headers = _login_headers(client, user.email, password)

    response = client.post("/auth/verify-email/request", headers=headers)
    assert response.status_code == 200

    body = response.json()
    assert "message" in body

    stored_tokens = db_session.scalars(
        select(EmailVerificationToken).where(EmailVerificationToken.user_id == user.id)
    ).all()
    assert len(stored_tokens) == 1

    # Ensure raw token value is never leaked anywhere in the response payload
    response_text = response.text
    for record in stored_tokens:
        assert record.token_hash not in response_text
    assert "token" not in body or body["token"] is None


def test_verify_email_valid_token_verifies_user_and_rejects_reuse(
    client: TestClient,
    db_session: Session,
):
    user = _create_user(
        db_session,
        email="confirm_me@example.com",
        is_verified=False,
    )
    raw_token = create_email_verification_token(db_session, user)

    verify_response = client.post("/auth/verify-email", json={"token": raw_token})
    assert verify_response.status_code == 200

    db_session.refresh(user)
    assert user.is_verified is True

    # Reusing the same token must return 400
    reuse_response = client.post("/auth/verify-email", json={"token": raw_token})
    assert reuse_response.status_code == 400


def test_verify_email_invalid_token_returns_400(client: TestClient):
    response = client.post("/auth/verify-email", json={"token": "invalid-token-value"})
    assert response.status_code == 400


def test_verify_email_expired_token_returns_400(
    client: TestClient,
    db_session: Session,
):
    user = _create_user(
        db_session,
        email="expired_route@example.com",
        is_verified=False,
    )
    raw_token = "expired-route-token"
    expired = EmailVerificationToken(
        user_id=user.id,
        token_hash=hash_email_verification_token(raw_token),
        expires_at=datetime.now(timezone.utc) - timedelta(hours=1),
        used=False,
    )
    db_session.add(expired)
    db_session.commit()

    response = client.post("/auth/verify-email", json={"token": raw_token})
    assert response.status_code == 400

    db_session.refresh(user)
    assert user.is_verified is False


def test_verify_email_used_token_returns_400(
    client: TestClient,
    db_session: Session,
):
    user = _create_user(
        db_session,
        email="used_route@example.com",
        is_verified=False,
    )
    raw_token = "used-route-token"
    used = EmailVerificationToken(
        user_id=user.id,
        token_hash=hash_email_verification_token(raw_token),
        expires_at=get_email_verification_expiry(),
        used=True,
    )
    db_session.add(used)
    db_session.commit()

    response = client.post("/auth/verify-email", json={"token": raw_token})
    assert response.status_code == 400

    db_session.refresh(user)
    assert user.is_verified is False
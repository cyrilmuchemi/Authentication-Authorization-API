from datetime import datetime, timedelta, timezone

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
import pytest

from app.database import Base
from app.models.email_verification_token import EmailVerificationToken
from app.models.user import User
from app.services.email_verification import (
    get_email_verification_expiry,
    hash_email_verification_token,
)
from app.services.email_verification_service import (
    create_email_verification_token,
    verify_email_token,
)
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


def _create_user(
    db: Session,
    email: str = "verify_service@example.com",
    is_active: bool = True,
    is_verified: bool = False,
) -> User:
    user = User(
        email=email,
        hashed_password=hash_password("StrongPassword123!"),
        role="user",
        is_active=is_active,
        is_verified=is_verified,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def test_create_token_returns_raw_string_and_stores_only_hash(db_session: Session):
    user = _create_user(db_session, email="raw_vs_hash@example.com")

    raw_token = create_email_verification_token(db_session, user)

    assert isinstance(raw_token, str)
    assert len(raw_token) > 0

    stored = db_session.scalar(
        select(EmailVerificationToken).where(EmailVerificationToken.user_id == user.id)
    )
    assert stored is not None
    assert stored.token_hash == hash_email_verification_token(raw_token)
    assert stored.token_hash != raw_token
    assert stored.used is False


def test_create_token_rolls_back_on_commit_failure(db_session: Session, monkeypatch):
    user = _create_user(db_session, email="create_rollback@example.com")

    def failing_commit():
        raise RuntimeError("Simulated DB commit failure during token creation")

    monkeypatch.setattr(db_session, "commit", failing_commit)

    with pytest.raises(RuntimeError, match="Simulated DB commit failure during token creation"):
        create_email_verification_token(db_session, user)

    db_session.expire_all()
    tokens = db_session.scalars(
        select(EmailVerificationToken).where(EmailVerificationToken.user_id == user.id)
    ).all()
    assert tokens == []


def test_verify_valid_token_succeeds_marks_user_verified_and_blocks_reuse(
    db_session: Session,
):
    user = _create_user(db_session, email="valid_verify@example.com", is_verified=False)
    raw_token = create_email_verification_token(db_session, user)

    assert verify_email_token(db_session, raw_token) is True

    db_session.refresh(user)
    assert user.is_verified is True

    stored = db_session.scalar(
        select(EmailVerificationToken).where(EmailVerificationToken.user_id == user.id)
    )
    assert stored is not None
    assert stored.used is True

    assert verify_email_token(db_session, raw_token) is False


def test_verify_rejects_inactive_user(db_session: Session):
    user = _create_user(
        db_session,
        email="inactive_verify@example.com",
        is_active=False,
        is_verified=False,
    )
    raw_token = create_email_verification_token(db_session, user)

    assert verify_email_token(db_session, raw_token) is False

    db_session.refresh(user)
    assert user.is_verified is False

    stored = db_session.scalar(
        select(EmailVerificationToken).where(EmailVerificationToken.user_id == user.id)
    )
    assert stored is not None
    assert stored.used is False


def test_verify_rejects_invalid_token(db_session: Session):
    assert verify_email_token(db_session, "nonexistent-or-invalid-token") is False


def test_verify_rejects_expired_token(db_session: Session):
    user = _create_user(db_session, email="expired_verify@example.com", is_verified=False)
    raw_token = "expired-verification-token"

    expired_record = EmailVerificationToken(
        user_id=user.id,
        token_hash=hash_email_verification_token(raw_token),
        expires_at=datetime.now(timezone.utc) - timedelta(minutes=5),
        used=False,
    )
    db_session.add(expired_record)
    db_session.commit()

    assert verify_email_token(db_session, raw_token) is False
    db_session.refresh(user)
    assert user.is_verified is False


def test_verify_rejects_already_used_token(db_session: Session):
    user = _create_user(db_session, email="used_verify@example.com", is_verified=False)
    raw_token = "already-used-verification-token"

    used_record = EmailVerificationToken(
        user_id=user.id,
        token_hash=hash_email_verification_token(raw_token),
        expires_at=get_email_verification_expiry(),
        used=True,
    )
    db_session.add(used_record)
    db_session.commit()

    assert verify_email_token(db_session, raw_token) is False
    db_session.refresh(user)
    assert user.is_verified is False


def test_verify_rolls_back_on_commit_failure(db_session: Session, monkeypatch):
    user = _create_user(db_session, email="rollback_verify@example.com", is_verified=False)
    raw_token = create_email_verification_token(db_session, user)

    def failing_commit():
        raise RuntimeError("Simulated DB commit failure")

    monkeypatch.setattr(db_session, "commit", failing_commit)

    with pytest.raises(RuntimeError, match="Simulated DB commit failure"):
        verify_email_token(db_session, raw_token)

    db_session.expire_all()
    refreshed_user = db_session.scalar(select(User).where(User.id == user.id))
    refreshed_token = db_session.scalar(
        select(EmailVerificationToken).where(EmailVerificationToken.user_id == user.id)
    )

    assert refreshed_user is not None
    assert refreshed_user.is_verified is False
    assert refreshed_token is not None
    assert refreshed_token.used is False
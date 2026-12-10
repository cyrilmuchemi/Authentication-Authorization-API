from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.password_reset_token import PasswordResetToken
from app.models.user import User
from app.services.password import hash_password


def _create_test_user(db: Session, email: str = "resetmodel@example.com") -> User:
    user = User(
        email=email,
        hashed_password=hash_password("StrongPassword123!"),
    )
    db.add(user)
    db.flush()
    return user


def test_password_reset_tokens_table_exists_and_columns_match(db_session: Session):
    inspector = inspect(db_session.bind)
    assert "password_reset_tokens" in inspector.get_table_names()

    columns = {col["name"]: col for col in inspector.get_columns("password_reset_tokens")}
    assert set(columns.keys()) == {
        "id",
        "user_id",
        "token_hash",
        "expires_at",
        "used",
        "created_at",
    }

    foreign_keys = inspector.get_foreign_keys("password_reset_tokens")
    assert any(
        fk["referred_table"] == "users"
        and fk["constrained_columns"] == ["user_id"]
        and fk["referred_columns"] == ["id"]
        for fk in foreign_keys
    )


def test_create_password_reset_token_persists_fields_and_defaults(db_session: Session):
    user = _create_test_user(db_session)
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=15)

    reset_token = PasswordResetToken(
        user_id=user.id,
        token_hash="a" * 64,
        expires_at=expires_at,
    )
    db_session.add(reset_token)
    db_session.flush()

    saved = db_session.scalar(
        select(PasswordResetToken).where(PasswordResetToken.id == reset_token.id)
    )
    assert saved is not None
    assert saved.user_id == user.id
    assert saved.token_hash == "a" * 64
    assert saved.used is False
    assert saved.created_at is not None

    saved_exp = saved.expires_at
    if saved_exp.tzinfo is None:
        saved_exp = saved_exp.replace(tzinfo=timezone.utc)
    assert abs((saved_exp - expires_at).total_seconds()) < 1


def test_password_reset_token_hash_must_be_unique(db_session: Session):
    user = _create_test_user(db_session, email="resetunique@example.com")
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=15)

    first = PasswordResetToken(
        user_id=user.id,
        token_hash="b" * 64,
        expires_at=expires_at,
    )
    second = PasswordResetToken(
        user_id=user.id,
        token_hash="b" * 64,
        expires_at=expires_at,
    )

    db_session.add(first)
    db_session.flush()
    db_session.add(second)

    with pytest.raises(IntegrityError):
        db_session.flush()

def test_password_reset_token_rejects_nonexistent_user_id(db_session: Session):
    reset_token = PasswordResetToken(
        user_id=999_999_999,
        token_hash="c" * 64,
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=15),
    )
    db_session.add(reset_token)

    with pytest.raises(IntegrityError):
        db_session.flush()
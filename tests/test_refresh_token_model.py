from datetime import datetime, timedelta, timezone

from sqlalchemy import Boolean, DateTime, Integer, String, inspect, select
from sqlalchemy.orm import Session

import app.models  # noqa: F401
from app.database import Base, engine
from app.models.refresh_token import RefreshToken
from app.models.user import User


def test_refresh_tokens_table_exists_and_columns_match():
    Base.metadata.create_all(bind=engine)
    inspector = inspect(engine)

    assert "refresh_tokens" in inspector.get_table_names()

    columns = {col["name"]: col for col in inspector.get_columns("refresh_tokens")}
    assert set(columns.keys()) == {
        "id",
        "user_id",
        "token_hash",
        "expires_at",
        "revoked",
        "created_at",
    }
    assert isinstance(columns["id"]["type"], Integer)
    assert isinstance(columns["user_id"]["type"], Integer)
    assert columns["user_id"]["nullable"] is False
    assert isinstance(columns["token_hash"]["type"], String)
    assert columns["token_hash"]["nullable"] is False
    assert isinstance(columns["expires_at"]["type"], DateTime)
    assert columns["expires_at"]["nullable"] is False
    assert isinstance(columns["revoked"]["type"], Boolean)
    assert columns["revoked"]["nullable"] is False
    assert isinstance(columns["created_at"]["type"], DateTime)
    assert columns["created_at"]["nullable"] is False


def test_create_refresh_token_persists_fields_and_defaults(db_session: Session):
    user = User(
        email="refreshtoken@example.com",
        hashed_password="$argon2id$v=19$m=65536,t=3,p=4$testrefreshhash",
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)

    expires_at = datetime.now(timezone.utc) + timedelta(days=7)
    token_row = RefreshToken(
        user_id=user.id,
        token_hash="hashed_refresh_token_value",
        expires_at=expires_at,
    )
    db_session.add(token_row)
    db_session.commit()
    db_session.refresh(token_row)

    fetched = db_session.scalar(
        select(RefreshToken).where(RefreshToken.id == token_row.id)
    )
    assert fetched is not None
    assert fetched.user_id == user.id
    assert fetched.token_hash == "hashed_refresh_token_value"
    assert fetched.revoked is False
    assert fetched.created_at is not None
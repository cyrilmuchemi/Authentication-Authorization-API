from collections.abc import Generator
import pytest
from sqlalchemy import Boolean, DateTime, Integer, String, inspect, select
from sqlalchemy.orm import Session
from app.database import Base, engine
from app.models.user import User


@pytest.fixture
def db_session() -> Generator[Session, None, None]:
    Base.metadata.create_all(bind=engine)
    connection = engine.connect()
    transaction = connection.begin()
    session = Session(bind=connection, join_transaction_mode="create_savepoint")

    try:
        yield session
    finally:
        session.close()
        transaction.rollback()
        connection.close()

def test_users_table_exists_and_columns_match():
    Base.metadata.create_all(bind=engine)
    inspector = inspect(engine)

    assert "users" in inspector.get_table_names()

    columns = {col["name"]: col for col in inspector.get_columns("users")}
    assert set(columns.keys()) == {
        "id",
        "email",
        "hashed_password",
        "is_active",
        "created_at"
    }

    assert isinstance(columns["id"]["type"], Integer)
    assert isinstance(columns["email"]["type"], String)
    assert columns["email"]["nullable"] is False
    assert isinstance(columns["hashed_password"]["type"], String)
    assert columns["hashed_password"]["nullable"] is False
    assert isinstance(columns["is_active"]["type"], Boolean)
    assert isinstance(columns["created_at"]["type"], DateTime)

def test_create_user_persists_fields_and_defaults(db_session: Session):
    sample_hash = "$argon2id$v=19$m=65536,t=3,p=4$examplehashvalue"
    user = User(
        email="cyril@gmail.com",
        hashed_password = sample_hash
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)

    fetched = db_session.scalar(
        select(User).where(User.email == "cyril@gmail.com")
    )

    assert fetched is not None
    assert fetched.id is not None
    assert fetched.email == "cyril@gmail.com"
    assert fetched.hashed_password == sample_hash
    assert fetched.is_active is True
    assert fetched.created_at is not None
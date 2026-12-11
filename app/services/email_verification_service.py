from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.email_verification_token import EmailVerificationToken
from app.models.user import User
from app.services.email_verification import (
    generate_email_verification_token,
    get_email_verification_expiry,
    hash_email_verification_token,
)


def create_email_verification_token(db: Session, user: User) -> str:
    raw_token = generate_email_verification_token()
    token_hash = hash_email_verification_token(raw_token)
    expires_at = get_email_verification_expiry()

    verification_token = EmailVerificationToken(
        user_id=user.id,
        token_hash=token_hash,
        expires_at=expires_at,
        used=False,
    )
    db.add(verification_token)

    try:
        db.commit()
    except Exception:
        db.rollback()
        raise

    db.refresh(verification_token)
    return raw_token


def verify_email_token(db: Session, token: str) -> bool:
    if not token:
        return False

    token_hash = hash_email_verification_token(token)
    verification_token = db.scalar(
        select(EmailVerificationToken).where(
            EmailVerificationToken.token_hash == token_hash
        )
    )

    if verification_token is None or verification_token.used:
        return False

    now = datetime.now(timezone.utc)
    expires_at = verification_token.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at <= now:
        return False

    user = db.scalar(select(User).where(User.id == verification_token.user_id))
    if user is None or not user.is_active:
        return False

    verification_token.used = True
    user.is_verified = True

    try:
        db.commit()
    except Exception:
        db.rollback()
        raise

    return True
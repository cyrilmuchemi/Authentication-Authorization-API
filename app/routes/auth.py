import logging
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from jwt.exceptions import InvalidTokenError

from app.models.password_reset_token import PasswordResetToken
from app.schemas.user import ForgotPasswordRequest, PasswordChangeRequest, ResetPasswordRequest, VerifyEmailRequest
from app.config import settings
from app.database import get_db
from app.dependencies.auth import get_current_user
from app.dependencies.permisions import require_admin
from app.models.user import User
from app.models.refresh_token import RefreshToken
from app.schemas.user import TokenPairResponse, UserCreate, UserLogin, UserResponse, RefreshTokenRequest, PasswordChangeRequest
from app.services.email_verification_service import create_email_verification_token, verify_email_token
from app.services.password import hash_password, verify_password
from app.services.password_reset import generate_password_reset_token, get_password_reset_expiry, hash_password_reset_token
from app.services.token import create_access_token, create_refresh_token, hash_refresh_token, decode_token

router = APIRouter(prefix="/auth", tags=["auth"])
GENERIC_FORGOT_PASSWORD_MESSAGE = (
    "If an account with that email exists, a password reset token has been generated."
)

logger = logging.getLogger(__name__)


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
)
def register_user(
    payload: UserCreate,
    db: Session = Depends(get_db),
) -> User:
    existing_user = db.scalar(select(User).where(User.email == payload.email))
    if existing_user is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email is already registered",
        )

    new_user = User(
        email=payload.email,
        hashed_password=hash_password(payload.password),
    )
    db.add(new_user)

    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email is already registered",
        ) from exc

    db.refresh(new_user)
    return new_user


@router.post("/login", response_model=TokenPairResponse)
def login_user(
    payload: UserLogin,
    db: Session = Depends(get_db),
) -> TokenPairResponse:
    user = db.scalar(select(User).where(User.email == payload.email))
    if (
        user is None
        or not user.is_active
        or not verify_password(payload.password, user.hashed_password)
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )
    subject = {"sub": str(user.id)}
    access_token = create_access_token(subject)
    refresh_token = create_refresh_token(subject)
    expires_at = datetime.now(timezone.utc) + timedelta(
        days = settings.REFRESH_TOKEN_EXPIRE_DAYS
    )
    refresh_token_record = RefreshToken(
        user_id=user.id,
        token_hash=hash_refresh_token(refresh_token),
        expires_at=expires_at
    )

    db.add(refresh_token_record)
    db.commit()

    return TokenPairResponse(
        access_token=access_token,
        refresh_token=refresh_token, 
        token_type="bearer"
        )


@router.get("/me", response_model=UserResponse)
def read_current_user(
    current_user: User = Depends(get_current_user),
) -> User:
    return current_user

@router.get("/admin")
def read_admin_dashboard(admin_user: User = Depends(require_admin)) -> dict[str, int | str]:
    return{
        "message": "Welcome to the admin section",
        "admin_id": admin_user.id
    }

@router.post("/refresh", response_model=TokenPairResponse)
def refresh_access_token(
    payload: RefreshTokenRequest,
    db: Session = Depends(get_db),
) -> TokenPairResponse:
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired refresh token",
        headers={"WWW-Authenticate": "Bearer"},
    )

    try:
        claims = decode_token(payload.refresh_token, expected_type="refresh")
        subject = claims.get("sub")
        if subject is None:
            raise unauthorized
        user_id = int(subject)
    except (InvalidTokenError, ValueError, TypeError):
        raise unauthorized from None

    token_hash = hash_refresh_token(payload.refresh_token)
    token_record = db.scalar(
        select(RefreshToken).where(
            RefreshToken.token_hash == token_hash,
            RefreshToken.user_id == user_id,
        )
    )

    if token_record is None or token_record.revoked:
        raise unauthorized

    now = datetime.now(timezone.utc)
    expires_at = token_record.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at <= now:
        raise unauthorized

    user = db.scalar(select(User).where(User.id == user_id))
    if user is None or not user.is_active:
        raise unauthorized

    token_record.revoked = True

    token_subject = {"sub": str(user.id)}
    new_access_token = create_access_token(token_subject)
    new_refresh_token = create_refresh_token(token_subject)
    new_expires_at = now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)

    new_refresh_record = RefreshToken(
        user_id=user.id,
        token_hash=hash_refresh_token(new_refresh_token),
        expires_at=new_expires_at,
    )
    db.add(new_refresh_record)

    try:
        db.commit()
    except Exception:
        db.rollback()
        raise

    return TokenPairResponse(
        access_token=new_access_token,
        refresh_token=new_refresh_token,
        token_type="bearer",
    )

@router.post("/logout", status_code=status.HTTP_200_OK)
def logout_user(
    payload: RefreshTokenRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db) 
) -> dict[str, str]:
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired refresh token",
        headers={"WWW-Authenticate": "Bearer"}
    )

    try:
        claims = decode_token(payload.refresh_token, expected_type="refresh")
        subject = claims.get("sub")
        if subject is None:
            raise unauthorized
        token_user_id = int(subject)
    except (InvalidTokenError, ValueError, TypeError):
        raise unauthorized from None

    if token_user_id != current_user.id:
        raise unauthorized

    token_hash = hash_refresh_token(payload.refresh_token)
    token_record = db.scalar(
        select(RefreshToken).where(
            RefreshToken.token_hash == token_hash,
            RefreshToken.user_id == current_user.id
        )
    )

    if token_record is None or token_record.revoked:
        raise unauthorized

    now = datetime.now(timezone.utc)
    expires_at = token_record.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at <= now:
        raise unauthorized

    token_record.revoked = True

    try:
        db.commit()
    except Exception:
        db.rollback()
        raise

    return {"message": "Logged out successfully"}

@router.post("/logout-all", status_code=status.HTTP_200_OK)
def logout_all_sessions(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, int | str]:
    stmt = (
        update(RefreshToken)
        .where(
            RefreshToken.user_id == current_user.id,
            RefreshToken.revoked.is_(False),
        )
        .values(revoked=True)
    )

    try:
        result = db.execute(stmt)
        db.commit()
    except Exception:
        db.rollback()
        raise

    sessions_revoked = result.rowcount if result.rowcount is not None else 0
    return {
        "message": "All sessions logged out successfully",
        "sessions_revoked": sessions_revoked,
    }

@router.post("/change-password", status_code=status.HTTP_200_OK)
def change_password(
    payload: PasswordChangeRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    if not verify_password(payload.current_password, current_user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect",
        )

    if payload.new_password == payload.current_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must be different from current password",
        )

    current_user.hashed_password = hash_password(payload.new_password)

    revoke_stmt = (
        update(RefreshToken)
        .where(
            RefreshToken.user_id == current_user.id,
            RefreshToken.revoked.is_(False),
        )
        .values(revoked=True)
    )

    try:
        db.execute(revoke_stmt)
        db.commit()
    except Exception:
        db.rollback()
        raise

    return {"message": "Password changed successfully"}

@router.post("/forgot-password", status_code=status.HTTP_200_OK)
def forgot_password(
    payload: ForgotPasswordRequest,
    db: Session = Depends(get_db),
) -> dict[str, str]:
    user = db.scalar(select(User).where(User.email == payload.email))

    if user is not None and user.is_active:
        invalidate_stmt = (
            update(PasswordResetToken)
            .where(
                PasswordResetToken.user_id == user.id,
                PasswordResetToken.used.is_(False),
            )
            .values(used=True)
        )
        db.execute(invalidate_stmt)

        raw_token = generate_password_reset_token()
        reset_record = PasswordResetToken(
            user_id=user.id,
            token_hash=hash_password_reset_token(raw_token),
            expires_at=get_password_reset_expiry(),
        )
        db.add(reset_record)

        try:
            db.commit()
        except Exception:
            db.rollback()
            raise

    return {"message": GENERIC_FORGOT_PASSWORD_MESSAGE}

@router.post("/reset-password", status_code=status.HTTP_200_OK)
def reset_password(
    payload: ResetPasswordRequest,
    db: Session = Depends(get_db),
) -> dict[str, str]:
    invalid_token_error = HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="Invalid or expired reset token",
    )

    token_hash = hash_password_reset_token(payload.token)
    reset_record = db.scalar(
        select(PasswordResetToken).where(PasswordResetToken.token_hash == token_hash)
    )

    if reset_record is None or reset_record.used:
        raise invalid_token_error

    now = datetime.now(timezone.utc)
    expires_at = reset_record.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at <= now:
        raise invalid_token_error

    user = db.scalar(select(User).where(User.id == reset_record.user_id))
    if user is None or not user.is_active:
        raise invalid_token_error

    user.hashed_password = hash_password(payload.new_password)
    reset_record.used = True

    revoke_tokens_stmt = (
        update(RefreshToken)
        .where(
            RefreshToken.user_id == user.id,
            RefreshToken.revoked.is_(False),
        )
        .values(revoked=True)
    )

    try:
        db.execute(revoke_tokens_stmt)
        db.commit()
    except Exception:
        db.rollback()
        raise

    return {"message": "Password reset successful"}

@router.post("/verify-email/request", status_code=status.HTTP_200_OK)
def request_email_verification(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if current_user.is_verified:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email address is already verified.",
        )

    raw_token = create_email_verification_token(db, current_user)

    logger.info(
        "Simulated verification email queued for user_id=%s (%s)",
        current_user.id,
        current_user.email,
    )
    _ = raw_token

    return {
        "message": "If your account is unverified, a verification email has been sent."
    }


@router.post("/verify-email", status_code=status.HTTP_200_OK)
def verify_email(
    payload: VerifyEmailRequest,
    db: Session = Depends(get_db),
):
    verified = verify_email_token(db, payload.token)
    if not verified:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid, expired, or already used verification token.",
        )

    return {"message": "Email address verified successfully."}
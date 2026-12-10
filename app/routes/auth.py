from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from jwt.exceptions import InvalidTokenError

from app.config import settings
from app.database import get_db
from app.dependencies.auth import get_current_user
from app.dependencies.permisions import require_admin
from app.models.user import User
from app.models.refresh_token import RefreshToken
from app.schemas.user import TokenPairResponse, UserCreate, UserLogin, UserResponse, RefreshTokenRequest, TokenResponse
from app.services.password import hash_password, verify_password
from app.services.token import create_access_token, create_refresh_token, hash_refresh_token, decode_token

router = APIRouter(prefix="/auth", tags=["auth"])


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
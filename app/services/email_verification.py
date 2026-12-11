from datetime import datetime, timedelta, timezone
import hashlib
import secrets

EMAIL_VERIFICATION_TOKEN_BYTES = 32
EMAIL_VERIFICATION_EXPIRY_HOURS = 24

def generate_email_verification_token() -> str:
    return secrets.token_urlsafe(EMAIL_VERIFICATION_TOKEN_BYTES)

def hash_email_verification_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()

def get_email_verification_expiry() -> datetime:
    return datetime.now(timezone.utc) + timedelta(hours=EMAIL_VERIFICATION_EXPIRY_HOURS)
import time
import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from redis.exceptions import RedisError
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import audit
from app.db import get_db
from app.models import RefreshToken, Role, User, as_utc
from app.schemas import LoginRequest, LogoutRequest, RefreshRequest, RegisterRequest, TokenResponse
from app.security.denylist import revoke
from app.security.deps import Principal, get_current_principal
from app.security import lockout
from app.security.mfa import verify_second_factor
from app.security.pii import email_context, normalize_email
from app.security.passwords import burn_verify_time, hash_password, verify_password
from app.security.tokens import hash_token, issue_access_token, new_refresh_token

router = APIRouter(prefix="/api/auth", tags=["auth"])

_REGISTERED = {"status": "registration_received"}


def _invalid_credentials() -> HTTPException:
    # One generic error for unknown email, wrong password and bad refresh token.
    return HTTPException(status_code=401, detail="invalid_credentials")


def _issue_tokens(db: Session, request: Request, user: User, family_id: uuid.UUID) -> TokenResponse:
    state = request.app.state
    access_token, expires_at = issue_access_token(user, state.signing_key, state.settings)
    raw_refresh = new_refresh_token()
    db.add(
        RefreshToken(
            user_id=user.id,
            token_hash=hash_token(raw_refresh),
            family_id=family_id,
            expires_at=datetime.now(UTC) + timedelta(seconds=state.settings.refresh_token_ttl_seconds),
        )
    )
    db.commit()
    return TokenResponse(
        access_token=access_token,
        expires_in=expires_at - int(time.time()),
        refresh_token=raw_refresh,
    )


@router.post("/register", status_code=202)
def register(body: RegisterRequest, request: Request, db: Session = Depends(get_db)) -> dict:
    """Always answers 202, so this endpoint cannot be used to discover which emails have accounts.
    (A real system would send a verification email either way.)"""
    vault = request.app.state.pii
    email_index = vault.blind_index(body.email)
    if db.scalar(select(User.id).where(User.email_index == email_index)) is not None:
        audit.record("register", "failure", reason="email_exists", request=request)
        return _REGISTERED
    user_id = uuid.uuid4()  # chosen up front: the email ciphertext is bound to it
    user = User(
        id=user_id,
        email_ciphertext=vault.encrypt(normalize_email(body.email), email_context(user_id)),
        email_index=email_index,
        display_name=body.display_name,
        password_hash=hash_password(body.password),
        role=Role.USER.value,
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError:  # two registrations for the same email raced
        db.rollback()
        audit.record("register", "failure", reason="email_exists", request=request)
        return _REGISTERED
    audit.record("register", "success", principal=str(user.id), request=request)
    return _REGISTERED


@router.post("/login", response_model=TokenResponse)
def login(body: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)) -> TokenResponse:
    state = request.app.state
    email_index = state.pii.blind_index(body.email)
    lockout.enforce(request, email_index)  # per-account back-off; unknown emails are throttled too

    user = db.scalar(select(User).where(User.email_index == email_index))
    if user is None:
        burn_verify_time(body.password)  # same timing as a wrong password
        lockout.register_failure(state.redis, email_index, state.settings)
        audit.record("login", "failure", reason="bad_credentials", request=request)
        raise _invalid_credentials()
    if not verify_password(user.password_hash, body.password):
        lockout.register_failure(state.redis, email_index, state.settings)
        audit.record("login", "failure", principal=str(user.id), reason="bad_credentials", request=request)
        raise _invalid_credentials()

    if user.mfa_enabled:
        if not body.otp:
            # Tells the client to ask for a code. Like most providers this confirms the password was
            # right; the second factor (and the back-off on wrong codes) is what protects the account.
            audit.record("login", "failure", principal=str(user.id), reason="mfa_required", request=request)
            raise HTTPException(status_code=401, detail="mfa_required")
        factor = verify_second_factor(db, user, state.pii, body.otp)
        if factor is None:
            db.rollback()
            lockout.register_failure(state.redis, email_index, state.settings)
            audit.record("login", "failure", principal=str(user.id), reason="bad_second_factor", request=request)
            raise _invalid_credentials()
        if factor == "recovery":
            audit.record("mfa_recovery_code_used", "success", principal=str(user.id), request=request)

    lockout.reset(state.redis, email_index)
    audit.record("login", "success", principal=str(user.id), request=request)
    response.headers["Cache-Control"] = "no-store"
    return _issue_tokens(db, request, user, family_id=uuid.uuid4())


@router.post("/refresh", response_model=TokenResponse)
def refresh(body: RefreshRequest, request: Request, response: Response, db: Session = Depends(get_db)) -> TokenResponse:
    """Refresh-token rotation with reuse detection: each refresh token works once. Presenting a used
    or revoked one means it was probably stolen, so the whole family (that login session) is revoked."""
    current = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(body.refresh_token)).with_for_update()
    )
    if current is None:
        audit.record("refresh", "failure", reason="unknown_token", request=request)
        raise _invalid_credentials()
    user_id = str(current.user_id)

    if current.used or current.revoked:
        db.execute(update(RefreshToken).where(RefreshToken.family_id == current.family_id).values(revoked=True))
        db.commit()
        audit.record("refresh_token_reuse", "denied", principal=user_id, reason="family_revoked", request=request)
        raise _invalid_credentials()
    if as_utc(current.expires_at) < datetime.now(UTC):
        audit.record("refresh", "failure", principal=user_id, reason="expired", request=request)
        raise _invalid_credentials()

    current.used = True
    user = db.get(User, current.user_id)
    audit.record("refresh", "success", principal=user_id, request=request)
    response.headers["Cache-Control"] = "no-store"
    return _issue_tokens(db, request, user, family_id=current.family_id)


@router.post("/logout", status_code=204)
def logout(
    request: Request,
    body: LogoutRequest | None = None,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> Response:
    """Kills the current access token immediately (jti denylist) and the refresh-token family."""
    try:
        revoke(request.app.state.redis, principal.jti, principal.expires_at)
    except RedisError as exc:
        raise HTTPException(status_code=503, detail="temporarily_unavailable") from exc

    if body and body.refresh_token:
        token = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == hash_token(body.refresh_token)))
        if token is not None and token.user_id == principal.user_id:
            db.execute(update(RefreshToken).where(RefreshToken.family_id == token.family_id).values(revoked=True))
            db.commit()
    audit.record("logout", "success", principal=str(principal.user_id), request=request)
    return Response(status_code=204)

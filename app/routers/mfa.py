"""MFA enrollment for the signed-in user. Every change needs the password again (or a code), so a
stolen access token cannot enroll the attacker's authenticator or switch MFA off."""

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import delete
from sqlalchemy.orm import Session

from app import audit
from app.db import get_db
from app.models import RecoveryCode, User
from app.schemas import MfaCodeRequest, MfaDisableRequest, ReauthRequest
from app.security import lockout
from app.security.deps import Principal, get_current_principal
from app.security.mfa import (
    hash_recovery_code,
    match_totp_step,
    new_recovery_codes,
    new_secret,
    provisioning_uri,
    totp_context,
    verify_second_factor,
)
from app.security.pii import email_context
from app.security.sessions import revoke_all_sessions

router = APIRouter(prefix="/api/users/me/mfa", tags=["mfa"])


def _me(db: Session, principal: Principal) -> User:
    user = db.get(User, principal.user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="not_found")
    return user


@router.post("/setup")
def setup(
    body: ReauthRequest,
    request: Request,
    response: Response,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> dict:
    """Step 1: a new secret for the authenticator app. MFA is not on until /enable proves a code."""
    user = _me(db, principal)
    if user.mfa_enabled:
        raise HTTPException(status_code=409, detail="mfa_already_enabled")
    lockout.reauthenticate(request, user, body.password, "mfa_setup")
    vault = request.app.state.pii
    secret = new_secret()
    user.totp_secret_ciphertext = vault.encrypt(secret, totp_context(user.id))
    user.totp_last_step = None
    db.commit()
    audit.record("mfa_setup", "success", principal=str(user.id), request=request)
    response.headers["Cache-Control"] = "no-store"
    account = vault.decrypt(user.email_ciphertext, email_context(user.id))
    return {"secret": secret, "otpauth_uri": provisioning_uri(secret, account)}


@router.post("/enable")
def enable(
    body: MfaCodeRequest,
    request: Request,
    response: Response,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> dict:
    """Step 2: prove the app is set up. Turns MFA on, returns recovery codes ONCE, and ends every
    existing session (including any an attacker opened with the password alone)."""
    user = _me(db, principal)
    if user.mfa_enabled:
        raise HTTPException(status_code=409, detail="mfa_already_enabled")
    if not user.totp_secret_ciphertext:
        raise HTTPException(status_code=409, detail="mfa_setup_required")
    lockout.enforce(request, user.email_index, principal=str(user.id))
    secret = request.app.state.pii.decrypt(user.totp_secret_ciphertext, totp_context(user.id))
    step = match_totp_step(secret, body.code, user.totp_last_step)
    if step is None:
        lockout.register_failure(request.app.state.redis, user.email_index, request.app.state.settings)
        audit.record("mfa_enable", "failure", principal=str(user.id), reason="bad_code", request=request)
        raise HTTPException(status_code=403, detail="invalid_code")

    codes = new_recovery_codes()
    user.mfa_enabled = True
    user.totp_last_step = step
    db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
    db.add_all(RecoveryCode(user_id=user.id, code_hash=hash_recovery_code(c)) for c in codes)
    revoke_all_sessions(request, db, user.id)
    db.commit()
    audit.record("mfa_enable", "success", principal=str(user.id), request=request)
    response.headers["Cache-Control"] = "no-store"
    return {"recovery_codes": codes, "note": "Shown once. All sessions were signed out; log in again with a code."}


@router.post("/disable", status_code=204)
def disable(
    body: MfaDisableRequest,
    request: Request,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> Response:
    """Needs both the password and a current code (or a recovery code)."""
    user = _me(db, principal)
    if not user.mfa_enabled:
        raise HTTPException(status_code=409, detail="mfa_not_enabled")
    lockout.reauthenticate(request, user, body.password, "mfa_disable")
    if verify_second_factor(db, user, request.app.state.pii, body.code) is None:
        db.rollback()
        lockout.register_failure(request.app.state.redis, user.email_index, request.app.state.settings)
        audit.record("mfa_disable", "failure", principal=str(user.id), reason="bad_code", request=request)
        raise HTTPException(status_code=403, detail="invalid_code")
    user.mfa_enabled = False
    user.totp_secret_ciphertext = None
    user.totp_last_step = None
    db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
    db.commit()
    audit.record("mfa_disable", "success", principal=str(user.id), request=request)
    return Response(status_code=204)

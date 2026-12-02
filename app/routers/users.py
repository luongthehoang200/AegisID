"""User self-service, including the privacy rights: access (export), erasure (delete) and
"sign out everywhere"."""

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from redis.exceptions import RedisError
from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from app import audit
from app.db import get_db
from app.models import RefreshToken, Role, User, as_utc
from app.schemas import ReauthRequest, UpdateProfileRequest, UserView
from app.security.denylist import revoke_all_for_user
from app.security.deps import Principal, authorize_self_or_admin, get_current_principal
from app.security.passwords import verify_password

router = APIRouter(prefix="/api/users", tags=["users"])


def _load(db: Session, user_id: uuid.UUID) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="not_found")
    return user


@router.get("/me", response_model=UserView)
def me(
    request: Request,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> UserView:
    return UserView.of(_load(db, principal.user_id), request.app.state.pii)


def _revoke_all_sessions(request: Request, db: Session, user_id: uuid.UUID) -> None:
    """Kills every refresh token and every outstanding access token for the user. Redis goes first:
    if it is down the action is refused (503), rather than claiming sessions were ended when the
    access tokens are still live."""
    try:
        revoke_all_for_user(request.app.state.redis, str(user_id), request.app.state.settings.access_token_ttl_seconds)
    except RedisError as exc:
        raise HTTPException(status_code=503, detail="temporarily_unavailable") from exc
    db.execute(update(RefreshToken).where(RefreshToken.user_id == user_id).values(revoked=True))


@router.get("/me/export")
def export_my_data(
    request: Request,
    response: Response,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> dict:
    """Right of access (GDPR art. 15 / CCPA): everything stored about the caller, decrypted.
    Secrets are left out on purpose: the password hash and refresh-token hashes are credentials,
    not information about the person."""
    user = _load(db, principal.user_id)
    tokens = db.scalars(select(RefreshToken).where(RefreshToken.user_id == user.id).order_by(RefreshToken.created_at))
    now = datetime.now(UTC)
    sessions: dict[uuid.UUID, dict] = {}
    for t in tokens:
        session = sessions.setdefault(
            t.family_id,
            {"session_id": str(t.family_id), "started_at": as_utc(t.created_at).isoformat(), "active": False},
        )
        session["last_refreshed_at"] = as_utc(t.created_at).isoformat()
        if not t.used and not t.revoked and as_utc(t.expires_at) > now:
            session["active"] = True

    audit.record("data_export", "success", principal=str(user.id), request=request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Disposition"] = 'attachment; filename="aegisid-export.json"'
    return {
        "generated_at": now.isoformat(),
        "profile": {
            **UserView.of(user, request.app.state.pii).model_dump(mode="json"),
            "created_at": as_utc(user.created_at).isoformat(),
        },
        "sessions": list(sessions.values()),
    }


@router.delete("/me/sessions", status_code=204)
def sign_out_everywhere(
    request: Request,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> Response:
    _revoke_all_sessions(request, db, principal.user_id)
    db.commit()
    audit.record("sign_out_everywhere", "success", principal=str(principal.user_id), request=request)
    return Response(status_code=204)


@router.delete("/me", status_code=204)
def delete_my_account(
    body: ReauthRequest,
    request: Request,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> Response:
    """Right to erasure (GDPR art. 17). Needs the password again, revokes every session, then
    hard-deletes the account. The audit trail keeps only the user id (no PII), as the security
    record of who did what."""
    user = _load(db, principal.user_id)
    if user.role == Role.IAM_ADMIN.value:
        # Same reason admins cannot change their own role: never delete the last way in.
        raise HTTPException(status_code=409, detail="admin_cannot_self_delete")
    if not verify_password(user.password_hash, body.password):
        audit.record("account_delete", "failure", principal=str(user.id), reason="reauth_failed", request=request)
        raise HTTPException(status_code=403, detail="reauthentication_failed")

    _revoke_all_sessions(request, db, user.id)
    db.execute(delete(RefreshToken).where(RefreshToken.user_id == user.id))
    db.delete(user)
    db.commit()
    audit.record("account_delete", "success", principal=str(principal.user_id), request=request)
    return Response(status_code=204)


@router.get("/{user_id}", response_model=UserView)
def get_user(
    user_id: uuid.UUID,
    request: Request,
    _: Principal = Depends(authorize_self_or_admin),
    db: Session = Depends(get_db),
) -> UserView:
    return UserView.of(_load(db, user_id), request.app.state.pii)


@router.patch("/{user_id}", response_model=UserView)
def update_profile(
    user_id: uuid.UUID,
    body: UpdateProfileRequest,
    request: Request,
    _: Principal = Depends(authorize_self_or_admin),
    db: Session = Depends(get_db),
) -> UserView:
    user = _load(db, user_id)
    user.display_name = body.display_name
    db.commit()
    return UserView.of(user, request.app.state.pii)

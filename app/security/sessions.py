import uuid

from fastapi import HTTPException, Request
from redis.exceptions import RedisError
from sqlalchemy import update
from sqlalchemy.orm import Session

from app.models import RefreshToken
from app.security.denylist import revoke_all_for_user


def revoke_all_sessions(request: Request, db: Session, user_id: uuid.UUID) -> None:
    """Kills every refresh token and every outstanding access token for the user. Redis goes first:
    if it is down the action is refused (503), rather than claiming sessions were ended when the
    access tokens are still live. The caller commits."""
    try:
        revoke_all_for_user(request.app.state.redis, str(user_id), request.app.state.settings.access_token_ttl_seconds)
    except RedisError as exc:
        raise HTTPException(status_code=503, detail="temporarily_unavailable") from exc
    db.execute(update(RefreshToken).where(RefreshToken.user_id == user_id).values(revoked=True))

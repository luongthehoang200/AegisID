"""FastAPI dependencies that authenticate and authorize every protected request.

Order per request: pre-auth rate limit (middleware) -> get_current_principal (JWT + denylist)
-> per-user rate limit -> require_admin / authorize_self_or_admin -> Pydantic body validation.
"""

import uuid
from dataclasses import dataclass
from typing import NoReturn

import jwt
from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app import audit
from app.models import Role
from app.ratelimit import check_user_limit
from app.security.denylist import is_revoked
from app.security.tokens import decode_access_token

_bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class Principal:
    user_id: uuid.UUID
    roles: tuple[str, ...]
    jti: str
    expires_at: int

    @property
    def is_admin(self) -> bool:
        return Role.IAM_ADMIN.value in self.roles


def _unauthorized(request: Request, reason: str) -> NoReturn:
    audit.record("authentication", "failure", reason=reason, request=request)
    raise HTTPException(
        status_code=401,
        detail="invalid_token",
        headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
    )


def _forbidden(request: Request, principal: Principal, reason: str) -> NoReturn:
    audit.record("authorization", "denied", principal=str(principal.user_id), reason=reason, request=request)
    raise HTTPException(status_code=403, detail="forbidden")


def get_current_principal(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> Principal:
    state = request.app.state
    if credentials is None:
        _unauthorized(request, "missing_token")
    try:
        claims = decode_access_token(credentials.credentials, state.signing_key, state.settings)
    except jwt.PyJWTError as exc:
        _unauthorized(request, type(exc).__name__)
    try:
        user_id = uuid.UUID(claims["sub"])
    except (ValueError, TypeError):
        _unauthorized(request, "bad_subject")
    if is_revoked(state.redis, claims["jti"], str(user_id), float(claims["iat"])):
        _unauthorized(request, "revoked")

    roles = claims.get("roles")
    roles = tuple(r for r in roles if isinstance(r, str)) if isinstance(roles, list) else ()
    principal = Principal(user_id=user_id, roles=roles, jti=claims["jti"], expires_at=int(claims["exp"]))

    check_user_limit(request, str(principal.user_id))
    return principal


def require_admin(request: Request, principal: Principal = Depends(get_current_principal)) -> Principal:
    if not principal.is_admin:
        _forbidden(request, principal, "admin_required")
    return principal


def can_access_user(principal: Principal, user_id: uuid.UUID) -> bool:
    """Object-level authorization (the BOLA/IDOR defence): a valid token is not enough,
    the caller must be the owner of the object or an IAM admin."""
    return principal.is_admin or principal.user_id == user_id


def authorize_self_or_admin(
    user_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(get_current_principal),
) -> Principal:
    # Runs before the database lookup, so a stranger gets 403 whether or not the id exists:
    # the API does not reveal which ids are real.
    if not can_access_user(principal, user_id):
        _forbidden(request, principal, "not_owner")
    return principal

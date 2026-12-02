"""Admin API. Protected twice: by the router-level dependency AND by require_admin on each route
(defence in depth: a route moved to another router by mistake stays protected)."""

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit
from app.db import get_db
from app.models import User
from app.schemas import RoleChangeRequest, UserView
from app.security.deps import Principal, require_admin

router = APIRouter(prefix="/api/admin/users", tags=["admin"], dependencies=[Depends(require_admin)])


@router.get("", response_model=list[UserView])
def list_users(
    request: Request,
    page: int = Query(0, ge=0),
    size: int = Query(20, ge=1, le=100),
    _: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[UserView]:
    users = db.scalars(select(User).order_by(User.created_at).offset(page * size).limit(size))
    return [UserView.of(u, request.app.state.pii) for u in users]


@router.patch("/{user_id}/role", response_model=UserView)
def change_role(
    user_id: uuid.UUID,
    body: RoleChangeRequest,
    request: Request,
    admin: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
) -> UserView:
    if admin.user_id == user_id:
        # Stops an admin from locking the last admin out by accident.
        raise HTTPException(status_code=409, detail="cannot_change_own_role")
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="not_found")
    previous = user.role
    user.role = body.role.value
    db.commit()
    audit.record(
        "role_change",
        "success",
        principal=str(admin.user_id),
        reason=f"target={user_id} from={previous} to={body.role.value}",
        request=request,
    )
    return UserView.of(user, request.app.state.pii)

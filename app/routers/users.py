import uuid

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import User
from app.schemas import UpdateProfileRequest, UserView
from app.security.deps import Principal, authorize_self_or_admin, get_current_principal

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

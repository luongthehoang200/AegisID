import uuid

from fastapi import APIRouter, Depends, HTTPException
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
def me(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)) -> User:
    return _load(db, principal.user_id)


@router.get("/{user_id}", response_model=UserView)
def get_user(
    user_id: uuid.UUID,
    _: Principal = Depends(authorize_self_or_admin),
    db: Session = Depends(get_db),
) -> User:
    return _load(db, user_id)


@router.patch("/{user_id}", response_model=UserView)
def update_profile(
    user_id: uuid.UUID,
    body: UpdateProfileRequest,
    _: Principal = Depends(authorize_self_or_admin),
    db: Session = Depends(get_db),
) -> User:
    user = _load(db, user_id)
    user.display_name = body.display_name
    db.commit()
    return user

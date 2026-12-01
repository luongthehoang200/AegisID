import logging

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.models import Role, User
from app.security.passwords import hash_password

log = logging.getLogger(__name__)


def ensure_bootstrap_admin(sessions: sessionmaker[Session], settings: Settings) -> None:
    """Creates the first IAM admin from env vars, if configured and not already present."""
    if not settings.bootstrap_admin_email or not settings.bootstrap_admin_password:
        return
    if len(settings.bootstrap_admin_password) < 12:
        raise ValueError("BOOTSTRAP_ADMIN_PASSWORD must be at least 12 characters")
    email = settings.bootstrap_admin_email.strip().lower()
    with sessions() as db:
        if db.scalar(select(User.id).where(User.email == email)) is not None:
            return
        db.add(User(email=email, display_name="IAM Admin",
                    password_hash=hash_password(settings.bootstrap_admin_password), role=Role.IAM_ADMIN.value))
        db.commit()
    log.info("Bootstrap IAM admin account created")

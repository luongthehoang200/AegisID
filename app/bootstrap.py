import logging
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.models import Role, User
from app.security.passwords import hash_password
from app.security.pii import PiiVault, email_context, normalize_email

log = logging.getLogger(__name__)


def ensure_bootstrap_admin(sessions: sessionmaker[Session], settings: Settings, vault: PiiVault) -> None:
    """Creates the first IAM admin from env vars, if configured and not already present."""
    if not settings.bootstrap_admin_email or not settings.bootstrap_admin_password:
        return
    if len(settings.bootstrap_admin_password) < 12:
        raise ValueError("BOOTSTRAP_ADMIN_PASSWORD must be at least 12 characters")
    email_index = vault.blind_index(settings.bootstrap_admin_email)
    with sessions() as db:
        if db.scalar(select(User.id).where(User.email_index == email_index)) is not None:
            return
        user_id = uuid.uuid4()
        db.add(User(
            id=user_id,
            email_ciphertext=vault.encrypt(normalize_email(settings.bootstrap_admin_email), email_context(user_id)),
            email_index=email_index,
            display_name="IAM Admin",
            password_hash=hash_password(settings.bootstrap_admin_password),
            role=Role.IAM_ADMIN.value,
        ))
        db.commit()
    log.info("Bootstrap IAM admin account created")

"""TOTP (RFC 6238) second factor and one-time recovery codes.

* Codes are accepted for the previous, current and next 30-second step (clock drift), compared in
  constant time, and only for steps after the last accepted one: a code can never be replayed.
* The TOTP secret is stored envelope-encrypted (app/security/pii.py), bound to the user's row.
* Recovery codes: 10 per enrollment, 60 random bits each, stored as SHA-256 hashes, single use.
"""

import hashlib
import hmac
import secrets
import time
from datetime import UTC, datetime

import pyotp
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import RecoveryCode, User

STEP_SECONDS = 30
_RECOVERY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # 32 symbols, no 0/O/1/I confusion


def totp_context(user_id) -> str:
    return f"users.totp_secret:{user_id}"


def new_secret() -> str:
    return pyotp.random_base32()  # 160 bits, the RFC 4226 recommendation


def provisioning_uri(secret: str, account: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=account, issuer_name="AegisID")


def match_totp_step(secret: str, code: str, last_step: int | None, now: float | None = None) -> int | None:
    """Returns the matched time step, or None. Steps at or before last_step are never accepted."""
    current = int((now if now is not None else time.time()) // STEP_SECONDS)
    totp = pyotp.TOTP(secret)
    for step in (current - 1, current, current + 1):
        if last_step is not None and step <= last_step:
            continue
        if hmac.compare_digest(totp.at(step * STEP_SECONDS), code):
            return step
    return None


def _normalize_recovery(code: str) -> str:
    return code.replace("-", "").replace(" ", "").upper()


def hash_recovery_code(code: str) -> str:
    return hashlib.sha256(_normalize_recovery(code).encode()).hexdigest()


def new_recovery_codes(count: int = 10) -> list[str]:
    codes = []
    for _ in range(count):
        raw = "".join(secrets.choice(_RECOVERY_ALPHABET) for _ in range(12))
        codes.append(f"{raw[:4]}-{raw[4:8]}-{raw[8:]}")
    return codes


def verify_second_factor(db: Session, user: User, vault, code: str) -> str | None:
    """Checks a TOTP code or a recovery code and consumes it. Returns "totp", "recovery" or None.
    Locks the user row first (SELECT ... FOR UPDATE on Postgres), so two concurrent logins cannot
    both spend the same code."""
    db.refresh(user, with_for_update=True)
    if not user.mfa_enabled or not user.totp_secret_ciphertext:
        return None
    if code.isdigit() and len(code) == 6:
        secret = vault.decrypt(user.totp_secret_ciphertext, totp_context(user.id))
        step = match_totp_step(secret, code, user.totp_last_step)
        if step is None:
            return None
        user.totp_last_step = step
        return "totp"
    stored = db.scalar(
        select(RecoveryCode).where(
            RecoveryCode.user_id == user.id,
            RecoveryCode.code_hash == hash_recovery_code(code),
            RecoveryCode.used_at.is_(None),
        )
    )
    if stored is None:
        return None
    stored.used_at = datetime.now(UTC)
    return "recovery"

"""Access tokens: RS256 JWT, 15 minutes, minimal claims (sub = user id, roles, jti).
No email or name inside: JWTs are signed, not encrypted, so anyone holding one can read it.

Refresh tokens: 256 random bits, opaque, stored only as a SHA-256 hash.
"""

import hashlib
import secrets
import time
import uuid

import jwt

from app.config import Settings
from app.models import User
from app.security.keys import SigningKey

ALGORITHM = "RS256"
REQUIRED_CLAIMS = ["exp", "iat", "nbf", "iss", "aud", "sub", "jti"]


def issue_access_token(user: User, key: SigningKey, settings: Settings) -> tuple[str, int]:
    issued_at = time.time()
    now = int(issued_at)
    expires_at = now + settings.access_token_ttl_seconds
    claims = {
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "sub": str(user.id),
        # Millisecond precision (RFC 7519 allows non-integer NumericDate), so a per-user revocation
        # cutoff does not also kill a token issued later in the same second.
        "iat": round(issued_at, 3),
        "nbf": now,
        "exp": expires_at,
        "jti": str(uuid.uuid4()),
        "roles": [user.role],
    }
    token = jwt.encode(claims, key.private_key, algorithm=ALGORITHM, headers={"kid": key.kid})
    return token, expires_at


def decode_access_token(token: str, key: SigningKey, settings: Settings) -> dict:
    """Pins the algorithm to RS256: blocks alg=none and RS256->HS256 key-confusion forgeries.
    Verifies signature, exp, nbf, issuer, audience, and that every required claim is present.
    Raises jwt.PyJWTError on any failure."""
    return jwt.decode(
        token,
        key.public_key,
        algorithms=[ALGORITHM],
        audience=settings.jwt_audience,
        issuer=settings.jwt_issuer,
        options={"require": REQUIRED_CLAIMS},
    )


def new_refresh_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()

"""Access-token revocation in Redis, kept only until the tokens would expire anyway.

* Per token: revoked jti values (logout).
* Per user: a cutoff time. Every token for that user issued at or before it is revoked
  (account deletion, "sign out everywhere"). One key per user instead of tracking every jti.

Tradeoff: if Redis is unreachable, lookups fail OPEN (token accepted) so an outage does not log out
every user. The exposure is bounded by the 15-minute token lifetime, and every failure increments
aegis_denylist_errors_total, which pages on-call.
"""

import logging
import time

from redis import Redis
from redis.exceptions import RedisError

from app.audit import DENYLIST_ERRORS

log = logging.getLogger(__name__)
PREFIX = "denylist:jti:"
USER_PREFIX = "denylist:user:"


def revoke(redis: Redis, jti: str, expires_at: int) -> None:
    ttl = expires_at - int(time.time())
    if ttl > 0:
        redis.set(PREFIX + jti, "1", ex=ttl)


def revoke_all_for_user(redis: Redis, user_id: str, token_ttl_seconds: int) -> None:
    """Revokes every access token already issued to this user. Raises RedisError if Redis is down,
    so callers can refuse the operation instead of silently leaving tokens alive."""
    redis.set(USER_PREFIX + user_id, repr(time.time()), ex=token_ttl_seconds)


def is_revoked(redis: Redis, jti: str, user_id: str, issued_at: float) -> bool:
    try:
        jti_hit, cutoff = redis.mget(PREFIX + jti, USER_PREFIX + user_id)  # one round trip
        return jti_hit is not None or (cutoff is not None and issued_at <= float(cutoff))
    except RedisError:
        DENYLIST_ERRORS.inc()
        log.exception("Denylist lookup failed; accepting token (fail-open)")
        return False

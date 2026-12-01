"""Revoked access-token IDs (jti), kept in Redis only until the token would expire anyway.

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


def revoke(redis: Redis, jti: str, expires_at: int) -> None:
    ttl = expires_at - int(time.time())
    if ttl > 0:
        redis.set(PREFIX + jti, "1", ex=ttl)


def is_revoked(redis: Redis, jti: str) -> bool:
    try:
        return bool(redis.exists(PREFIX + jti))
    except RedisError:
        DENYLIST_ERRORS.inc()
        log.exception("Denylist lookup failed; accepting token (fail-open)")
        return False

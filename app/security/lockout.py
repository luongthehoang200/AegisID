"""Per-account progressive back-off for password guessing, on top of the per-IP limits.

Per-IP limits do not stop a botnet spreading guesses for one account across thousands of IPs, so
failures are also counted per account. The first FREE attempts in the window are free; after that
each failure doubles the wait (2s, 4s, 8s ... capped at lockout_max_delay_seconds).

* Keyed by the blind index of the submitted email, whether or not the account exists, so unknown
  emails are throttled exactly like real ones (no account enumeration) and Redis holds no email.
* A delay, never a permanent lock: an attacker can slow a victim's logins down but cannot lock the
  account for good. A success clears the counter.
* Redis errors propagate: login already fails closed when Redis is down (see app/ratelimit.py).
"""

from fastapi import HTTPException, Request
from redis import Redis

from app import audit
from app.config import Settings
from app.security.passwords import verify_password

_FAILS = "lockout:fails:"
_UNTIL = "lockout:until:"


def retry_after(redis: Redis, account_key: str) -> int:
    """Seconds the caller must wait before the next password attempt (0 = go ahead)."""
    return max(0, redis.ttl(_UNTIL + account_key))


def register_failure(redis: Redis, account_key: str, settings: Settings) -> None:
    pipe = redis.pipeline()
    pipe.incr(_FAILS + account_key)
    pipe.expire(_FAILS + account_key, settings.lockout_window_seconds)
    failures = pipe.execute()[0]
    over = failures - settings.lockout_free_attempts
    if over > 0:
        delay = min(2**over, settings.lockout_max_delay_seconds)
        redis.set(_UNTIL + account_key, "1", ex=delay)


def reset(redis: Redis, account_key: str) -> None:
    redis.delete(_FAILS + account_key, _UNTIL + account_key)


def enforce(request: Request, account_key: str, principal: str | None = None) -> None:
    wait = retry_after(request.app.state.redis, account_key)
    if wait:
        audit.record("rate_limit", "denied", principal=principal, reason="account_backoff", request=request)
        raise HTTPException(status_code=429, detail="too_many_requests", headers={"Retry-After": str(wait)})


def reauthenticate(request: Request, user, password: str, action: str) -> None:
    """Password re-check for sensitive actions (delete account, MFA changes). Shares the login
    back-off, so a stolen access token cannot be used to brute-force the password here instead."""
    redis, settings = request.app.state.redis, request.app.state.settings
    enforce(request, user.email_index, principal=str(user.id))
    if not verify_password(user.password_hash, password):
        register_failure(redis, user.email_index, settings)
        audit.record(action, "failure", principal=str(user.id), reason="reauth_failed", request=request)
        raise HTTPException(status_code=403, detail="reauthentication_failed")

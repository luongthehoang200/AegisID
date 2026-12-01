"""Distributed token-bucket rate limiting in Redis.

One atomic Lua script per check, so N app instances share one limit (an in-memory limiter would
silently allow N times the configured rate). Two layers:

* PreAuthRateLimitMiddleware, before any token parsing: per-IP limit on everything, plus a strict
  per-IP limit on /api/auth/** to slow credential stuffing. Runs first so a flood cannot burn CPU
  on RSA signature checks.
* check_user_limit, called after the token is verified: per-user limit keyed by the token subject.
  Keying by identity matters because an office NAT can put hundreds of employees behind one IP.

If Redis is down, /api/auth/** fails CLOSED (503) and everything else fails OPEN.
"""

import logging
from dataclasses import dataclass
from pathlib import Path

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse
from redis import Redis
from redis.exceptions import RedisError
from starlette.concurrency import run_in_threadpool
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response

from app import audit

log = logging.getLogger(__name__)
_LUA = (Path(__file__).parent / "token_bucket.lua").read_text()


@dataclass(frozen=True)
class Limit:
    capacity: int
    refill_per_second: float


@dataclass(frozen=True)
class Decision:
    allowed: bool
    retry_after: int


class RateLimiter:
    def __init__(self, redis: Redis):
        self._script = redis.register_script(_LUA)

    def try_consume(self, key: str, limit: Limit) -> Decision:
        """Raises redis.exceptions.RedisError when Redis is unavailable; callers pick fail-open or fail-closed."""
        allowed, retry_after = self._script(keys=[key], args=[limit.capacity, limit.refill_per_second])
        return Decision(allowed=int(allowed) == 1, retry_after=int(retry_after))


def too_many_requests(retry_after: int) -> JSONResponse:
    return JSONResponse({"error": "too_many_requests"}, status_code=429, headers={"Retry-After": str(max(1, retry_after))})


class PreAuthRateLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        if request.url.path == "/health":
            return await call_next(request)

        settings = request.app.state.settings
        limiter: RateLimiter = request.app.state.limiter
        ip = audit.client_ip(request)

        # (bucket name, limit, fail closed if Redis is down)
        checks: list[tuple[str, Limit, bool]] = []
        if request.url.path.startswith("/api/auth/") and request.url.path != "/api/auth/logout":
            checks.append(("rl:auth", Limit(settings.rl_auth_capacity, settings.rl_auth_refill_per_second), True))
        checks.append(("rl:ip", Limit(settings.rl_ip_capacity, settings.rl_ip_refill_per_second), False))

        for bucket, limit, fail_closed in checks:
            try:
                decision = await run_in_threadpool(limiter.try_consume, f"{bucket}:{ip}", limit)
            except RedisError:
                if fail_closed:
                    log.exception("Rate limiter unavailable on an auth endpoint; failing closed")
                    return JSONResponse({"error": "temporarily_unavailable"}, status_code=503)
                log.warning("Rate limiter unavailable; failing open for %s", request.url.path)
                continue
            if not decision.allowed:
                audit.record("rate_limit", "denied", reason=bucket, request=request)
                return too_many_requests(decision.retry_after)

        return await call_next(request)


def check_user_limit(request: Request, user_id: str) -> None:
    """Per-user bucket, called from the auth dependency. Raises 429 when exhausted. Fails open."""
    settings = request.app.state.settings
    limiter: RateLimiter = request.app.state.limiter
    try:
        decision = limiter.try_consume(
            f"rl:user:{user_id}", Limit(settings.rl_user_capacity, settings.rl_user_refill_per_second)
        )
    except RedisError:
        log.warning("Rate limiter unavailable; failing open for user bucket")
        return
    if not decision.allowed:
        audit.record("rate_limit", "denied", principal=user_id, reason="rl:user", request=request)
        raise HTTPException(
            status_code=429,
            detail="too_many_requests",
            headers={"Retry-After": str(max(1, decision.retry_after))},
        )

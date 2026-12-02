"""App factory. Run with: uvicorn app.main:create_app --factory"""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from prometheus_client import start_http_server
from redis import Redis

from app import audit
from app.bootstrap import ensure_bootstrap_admin
from app.config import Settings
from app.db import Base, make_sessionmaker
from app.errors import register_error_handlers
from app.middleware import MetricsMiddleware, SecurityHeadersMiddleware
from app.ratelimit import PreAuthRateLimitMiddleware, RateLimiter
from app.routers import admin, auth, mfa, users
from app.security.keys import load_signing_key
from app.security.pii import PiiVault, parse_key


def create_app(settings: Settings | None = None, redis_client: Redis | None = None) -> FastAPI:
    settings = settings or Settings()
    if not logging.getLogger().handlers:
        logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    audit.configure(parse_key(settings.audit_chain_key, "AUDIT_CHAIN_KEY") if settings.audit_chain_key else None)

    engine, sessions = make_sessionmaker(settings.database_url)
    redis_client = redis_client or Redis.from_url(
        settings.redis_url, decode_responses=True, socket_timeout=0.5, socket_connect_timeout=0.5
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if settings.auto_create_schema:
            Base.metadata.create_all(engine)
        ensure_bootstrap_admin(sessions, settings, app.state.pii)
        if settings.metrics_port:
            start_http_server(settings.metrics_port)  # separate, unpublished port
        yield
        engine.dispose()

    app = FastAPI(
        title="AegisID",
        lifespan=lifespan,
        docs_url="/docs" if settings.enable_docs else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.enable_docs else None,
    )
    app.state.settings = settings
    app.state.sessions = sessions
    app.state.redis = redis_client
    app.state.limiter = RateLimiter(redis_client)
    app.state.signing_key = load_signing_key(settings)
    app.state.pii = PiiVault.from_settings(settings)

    register_error_handlers(app)
    app.include_router(auth.router)
    app.include_router(users.router)
    app.include_router(mfa.router)
    app.include_router(admin.router)

    @app.get("/.well-known/jwks.json", tags=["auth"])
    def jwks(request: Request) -> dict:
        return request.app.state.signing_key.jwks()

    @app.get("/health", include_in_schema=False)
    def health() -> dict:
        return {"status": "ok"}

    # Starlette runs the LAST added middleware FIRST: metrics -> security headers -> rate limit -> routes.
    app.add_middleware(PreAuthRateLimitMiddleware)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(MetricsMiddleware)
    return app

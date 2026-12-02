from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """All configuration comes from environment variables (12-factor). Field FOO_BAR <- env FOO_BAR."""

    model_config = SettingsConfigDict(extra="ignore")

    database_url: str = "postgresql+psycopg://aegisid@localhost:5432/aegisid"
    redis_url: str = "redis://localhost:6379/0"

    jwt_issuer: str = "https://aegisid.local"
    jwt_audience: str = "aegisid-api"
    access_token_ttl_seconds: int = 15 * 60
    refresh_token_ttl_seconds: int = 7 * 24 * 3600
    # PEM file with an RSA private key. Empty = generate an ephemeral key at startup (dev only).
    jwt_private_key_path: str = ""

    # Token buckets: capacity = burst size, refill = sustained requests per second.
    rl_ip_capacity: int = 100            # every request, per client IP, before authentication
    rl_ip_refill_per_second: float = 20
    rl_auth_capacity: int = 10           # /api/auth/**, per IP; fails closed if Redis is down
    rl_auth_refill_per_second: float = 0.1667  # ~10 per minute
    rl_user_capacity: int = 60           # authenticated requests, per token subject
    rl_user_refill_per_second: float = 10

    # Per-account back-off on failed passwords (app/security/lockout.py).
    lockout_free_attempts: int = 5
    lockout_window_seconds: int = 15 * 60
    lockout_max_delay_seconds: int = 15 * 60

    # Prometheus metrics on a separate port that is never published publicly. 0 = disabled.
    metrics_port: int = 9100
    # Create tables on startup (tests/dev). Production uses `alembic upgrade head`.
    auto_create_schema: bool = False
    # Interactive API docs are off by default: no free map of the attack surface in production.
    enable_docs: bool = False

    # PII encryption at rest (see app/security/pii.py). Base64, 32 bytes each; generate with
    # python -c "from app.security.pii import generate_key; print(generate_key())"
    # Empty = ephemeral dev keys (stored emails become unreadable after a restart).
    pii_master_key: str = ""
    pii_retired_master_keys: str = ""  # comma-separated, decrypt-only, kept during key rotation
    blind_index_key: str = ""

    # HMAC key for the tamper-evident audit chain (base64, 32 bytes). Keep it outside the log
    # pipeline: whoever holds it can rewrite history undetected. Empty = ephemeral (dev only).
    audit_chain_key: str = ""

    bootstrap_admin_email: str = ""
    bootstrap_admin_password: str = ""

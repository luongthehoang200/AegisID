"""Tests run without Docker: SQLite for the database and fakeredis (with real Lua via lupa) for Redis."""

import uuid
from collections.abc import Iterator

import fakeredis
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app

PASSWORD = "correct-horse-battery"
RELAXED_LIMITS = {
    "rl_auth_capacity": 1000,
    "rl_auth_refill_per_second": 1000,
    "rl_ip_capacity": 10000,
    "rl_ip_refill_per_second": 1000,
}


def build_client(tmp_path, server: fakeredis.FakeServer | None = None, **overrides) -> TestClient:
    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'test.db'}",
        redis_url="redis://unused",
        metrics_port=0,
        auto_create_schema=True,
        **overrides,
    )
    redis_client = fakeredis.FakeRedis(server=server or fakeredis.FakeServer(), decode_responses=True)
    return TestClient(create_app(settings, redis_client=redis_client))


@pytest.fixture
def client(tmp_path) -> Iterator[TestClient]:
    with build_client(tmp_path, **RELAXED_LIMITS) as c:
        yield c


def register(client: TestClient, email: str | None = None) -> str:
    email = email or f"user-{uuid.uuid4()}@example.com"
    r = client.post("/api/auth/register", json={"email": email, "password": PASSWORD, "display_name": "Test User"})
    assert r.status_code == 202, r.text
    return email


def login(client: TestClient, email: str) -> dict:
    r = client.post("/api/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return r.json()


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def user_id_of(client: TestClient, token: str) -> str:
    r = client.get("/api/users/me", headers=bearer(token))
    assert r.status_code == 200, r.text
    return r.json()["id"]

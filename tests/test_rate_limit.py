import fakeredis

from tests.conftest import RELAXED_LIMITS, bearer, build_client, login, register


def test_credential_stuffing_is_throttled(tmp_path):
    with build_client(tmp_path, rl_auth_capacity=3, rl_auth_refill_per_second=0.01) as c:
        body = {"email": "victim@example.com", "password": "guess-password-1"}
        for _ in range(3):
            assert c.post("/api/auth/login", json=body).status_code == 401
        r = c.post("/api/auth/login", json=body)
        assert r.status_code == 429
        assert int(r.headers["Retry-After"]) >= 1


def test_per_user_limit_applies_after_authentication(tmp_path):
    with build_client(tmp_path, rl_user_capacity=2, rl_user_refill_per_second=0.01, **RELAXED_LIMITS) as c:
        token = login(c, register(c))["access_token"]
        assert c.get("/api/users/me", headers=bearer(token)).status_code == 200
        assert c.get("/api/users/me", headers=bearer(token)).status_code == 200
        assert c.get("/api/users/me", headers=bearer(token)).status_code == 429


def test_redis_outage_fails_closed_on_auth_and_open_elsewhere(tmp_path):
    server = fakeredis.FakeServer()
    with build_client(tmp_path, server=server, **RELAXED_LIMITS) as c:
        server.connected = False
        r = c.post("/api/auth/login", json={"email": "a@example.com", "password": "whatever-123"})
        assert r.status_code == 503                                       # login protected even without Redis
        assert c.get("/.well-known/jwks.json").status_code == 200         # rest of the API stays up

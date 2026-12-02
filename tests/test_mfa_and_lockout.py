"""TOTP second factor, recovery codes, and the per-account back-off."""

import time

import pyotp

from app.security.mfa import STEP_SECONDS, match_totp_step
from tests.conftest import PASSWORD, RELAXED_LIMITS, bearer, build_client, login, register


def _enroll(client, email):
    token = login(client, email)["access_token"]
    setup = client.post("/api/users/me/mfa/setup", headers=bearer(token), json={"password": PASSWORD})
    assert setup.status_code == 200
    assert setup.headers["cache-control"] == "no-store"
    totp = pyotp.TOTP(setup.json()["secret"])
    r = client.post("/api/users/me/mfa/enable", headers=bearer(token), json={"code": totp.now()})
    assert r.status_code == 200
    return token, totp, r.json()["recovery_codes"]


def _code_for_next_step(totp):
    return totp.at(time.time() + STEP_SECONDS)


def _login(client, email, password=PASSWORD, otp=None):
    body = {"email": email, "password": password}
    if otp:
        body["otp"] = otp
    return client.post("/api/auth/login", json=body)


# --- TOTP ---

def test_password_alone_is_not_enough_once_mfa_is_on(client):
    email = register(client)
    _enroll(client, email)
    r = _login(client, email)
    assert r.status_code == 401 and r.json()["error"] == "mfa_required"


def test_login_with_a_valid_code(client):
    email = register(client)
    _, totp, _ = _enroll(client, email)
    assert _login(client, email, otp=_code_for_next_step(totp)).status_code == 200


def test_wrong_code_is_rejected(client):
    email = register(client)
    _enroll(client, email)
    assert _login(client, email, otp="000000").status_code == 401


def test_a_code_cannot_be_replayed(client):
    email = register(client)
    _, totp, _ = _enroll(client, email)
    code = _code_for_next_step(totp)
    assert _login(client, email, otp=code).status_code == 200
    assert _login(client, email, otp=code).status_code == 401  # captured code is worthless


def test_enabling_mfa_signs_out_existing_sessions(client):
    email = register(client)
    other_device = login(client, email)
    token, _, _ = _enroll(client, email)
    assert client.get("/api/users/me", headers=bearer(token)).status_code == 401
    assert client.post("/api/auth/refresh", json={"refresh_token": other_device["refresh_token"]}).status_code == 401


def test_setup_requires_the_password(client):
    token = login(client, register(client))["access_token"]
    r = client.post("/api/users/me/mfa/setup", headers=bearer(token), json={"password": "not-my-password"})
    assert r.status_code == 403


def test_recovery_code_works_once(client):
    email = register(client)
    _, _, codes = _enroll(client, email)
    assert len(codes) == 10 and len(set(codes)) == 10
    assert _login(client, email, otp=codes[0].lower()).status_code == 200  # case/dash tolerant
    assert _login(client, email, otp=codes[0]).status_code == 401


def test_disable_needs_password_and_code(client):
    email = register(client)
    _, totp, codes = _enroll(client, email)
    token = _login(client, email, otp=codes[0]).json()["access_token"]
    bad = client.post("/api/users/me/mfa/disable", headers=bearer(token), json={"password": PASSWORD, "code": "123456"})
    assert bad.status_code == 403
    ok = client.post("/api/users/me/mfa/disable", headers=bearer(token), json={"password": PASSWORD, "code": codes[1]})
    assert ok.status_code == 204
    assert _login(client, email).status_code == 200  # password alone works again


def test_totp_secret_is_encrypted_and_not_exported(client, tmp_path):
    import sqlite3

    email = register(client)
    _, totp, codes = _enroll(client, email)
    dump = "\n".join(sqlite3.connect(tmp_path / "test.db").iterdump())
    assert totp.secret not in dump
    assert all(c not in dump and c.replace("-", "") not in dump for c in codes)
    token = _login(client, email, otp=codes[0]).json()["access_token"]
    export = client.get("/api/users/me/export", headers=bearer(token))
    assert export.json()["profile"]["mfa_enabled"] is True
    assert totp.secret not in export.text


def test_drift_window_and_replay_guard_unit():
    totp = pyotp.TOTP(pyotp.random_base32())
    now = 1_700_000_000
    step = now // STEP_SECONDS
    assert match_totp_step(totp.secret, totp.at(now - STEP_SECONDS), None, now) == step - 1
    assert match_totp_step(totp.secret, totp.at(now + 2 * STEP_SECONDS), None, now) is None  # too far ahead
    assert match_totp_step(totp.secret, totp.at(now), step, now) is None  # step already used


# --- per-account back-off ---

def _lockout_client(tmp_path, **extra):
    return build_client(tmp_path, lockout_free_attempts=3, **RELAXED_LIMITS, **extra)


def test_backoff_after_repeated_failures_even_with_the_right_password(tmp_path):
    with _lockout_client(tmp_path) as c:
        email = register(c)
        for _ in range(4):
            assert _login(c, email, password="wrong-password!").status_code == 401
        r = _login(c, email)
        assert r.status_code == 429
        assert int(r.headers["retry-after"]) >= 1


def test_unknown_emails_are_throttled_the_same_way(tmp_path):
    with _lockout_client(tmp_path) as c:
        for _ in range(4):
            assert _login(c, "nobody@example.com", password="wrong-password!").status_code == 401
        assert _login(c, "nobody@example.com", password="wrong-password!").status_code == 429


def test_backoff_doubles(tmp_path):
    with _lockout_client(tmp_path) as c:
        email = register(c)
        redis = c.app.state.redis
        key = c.app.state.pii.blind_index(email)
        waits = []
        for _ in range(3):
            from app.security.lockout import register_failure

            register_failure(redis, key, c.app.state.settings)
        for _ in range(3):
            register_failure(redis, key, c.app.state.settings)
            waits.append(redis.ttl(f"lockout:until:{key}"))
        assert waits == [2, 4, 8]


def test_success_resets_the_counter(tmp_path):
    with _lockout_client(tmp_path) as c:
        email = register(c)
        for _ in range(3):
            _login(c, email, password="wrong-password!")
        assert _login(c, email).status_code == 200
        assert _login(c, email, password="wrong-password!").status_code == 401  # counting from zero again


def test_reauth_shares_the_backoff(tmp_path):
    # A stolen access token must not become a way to brute-force the password.
    with _lockout_client(tmp_path) as c:
        email = register(c)
        token = login(c, email)["access_token"]
        statuses = [
            c.request("DELETE", "/api/users/me", headers=bearer(token), json={"password": "guess-number-x"}).status_code
            for _ in range(5)
        ]
        assert statuses[:4] == [403] * 4 and statuses[4] == 429
        assert _login(c, email).status_code == 429

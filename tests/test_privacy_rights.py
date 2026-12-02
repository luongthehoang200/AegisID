"""Privacy rights: data export, account deletion, and revoking every session at once."""

import sqlite3

import fakeredis

from tests.conftest import PASSWORD, RELAXED_LIMITS, bearer, build_client, login, register, user_id_of


def _delete(client, token, password=PASSWORD):
    return client.request("DELETE", "/api/users/me", headers=bearer(token), json={"password": password})


def test_export_contains_profile_and_sessions_but_no_secrets(client):
    email = register(client, "erin@example.com")
    first = login(client, email)
    login(client, email)  # a second device
    r = client.get("/api/users/me/export", headers=bearer(first["access_token"]))
    assert r.status_code == 200
    assert r.headers["cache-control"] == "no-store"
    data = r.json()
    assert data["profile"]["email"] == "erin@example.com"
    assert len(data["sessions"]) == 2 and all(s["active"] for s in data["sessions"])
    text = r.text
    assert "argon2" not in text and "password" not in text
    assert first["refresh_token"] not in text


def test_export_requires_authentication(client):
    assert client.get("/api/users/me/export").status_code == 401


def test_delete_requires_the_password_again(client):
    token = login(client, register(client))["access_token"]
    assert _delete(client, token, password="wrong-password-here").status_code == 403
    assert client.get("/api/users/me", headers=bearer(token)).status_code == 200  # nothing deleted


def test_deleted_account_is_gone_and_every_token_dies(client, tmp_path):
    email = register(client)
    laptop, phone = login(client, email), login(client, email)
    user_id = user_id_of(client, laptop["access_token"])

    assert _delete(client, laptop["access_token"]).status_code == 204

    # The other device's access token stops working immediately, not after 15 minutes.
    assert client.get(f"/api/users/{user_id}", headers=bearer(phone["access_token"])).status_code == 401
    assert client.post("/api/auth/refresh", json={"refresh_token": phone["refresh_token"]}).status_code == 401
    assert client.post("/api/auth/login", json={"email": email, "password": PASSWORD}).status_code == 401
    db = sqlite3.connect(tmp_path / "test.db")
    assert db.execute("select count(*) from users").fetchone()[0] == 0
    assert db.execute("select count(*) from refresh_tokens").fetchone()[0] == 0


def test_email_can_register_again_after_deletion(client):
    email = register(client)
    assert _delete(client, login(client, email)["access_token"]).status_code == 204
    register(client, email)
    assert login(client, email)["access_token"]


def test_sign_out_everywhere_kills_all_sessions_but_allows_new_login(client):
    email = register(client)
    a, b = login(client, email), login(client, email)
    assert client.delete("/api/users/me/sessions", headers=bearer(a["access_token"])).status_code == 204
    for session in (a, b):
        assert client.get("/api/users/me", headers=bearer(session["access_token"])).status_code == 401
        assert client.post("/api/auth/refresh", json={"refresh_token": session["refresh_token"]}).status_code == 401
    fresh = login(client, email)  # same second is fine: iat has millisecond precision
    assert client.get("/api/users/me", headers=bearer(fresh["access_token"])).status_code == 200


def test_admin_cannot_delete_own_account(tmp_path):
    with build_client(
        tmp_path, bootstrap_admin_email="root@example.com", bootstrap_admin_password="admin-password-123", **RELAXED_LIMITS
    ) as c:
        token = c.post("/api/auth/login", json={"email": "root@example.com", "password": "admin-password-123"}).json()["access_token"]
        assert _delete(c, token, password="admin-password-123").status_code == 409


def test_delete_is_refused_when_tokens_cannot_be_revoked(tmp_path):
    server = fakeredis.FakeServer()
    with build_client(tmp_path, server=server, **RELAXED_LIMITS) as c:
        email = register(c)
        token = login(c, email)["access_token"]
        server.connected = False
        assert _delete(c, token).status_code == 503
        server.connected = True
        assert c.get("/api/users/me", headers=bearer(token)).status_code == 200  # account untouched

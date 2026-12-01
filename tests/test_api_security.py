"""End-to-end checks of the security properties the README claims."""

import base64
import json
import time
import uuid

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from tests.conftest import PASSWORD, bearer, login, register, user_id_of


def _b64(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


def _claims(**overrides) -> dict:
    now = int(time.time())
    claims = {
        "iss": "https://aegisid.local",
        "aud": "aegisid-api",
        "sub": str(uuid.uuid4()),
        "iat": now,
        "nbf": now,
        "exp": now + 600,
        "jti": str(uuid.uuid4()),
        "roles": ["IAM_ADMIN"],
    }
    claims.update(overrides)
    return claims


# --- authorization (BOLA / IDOR) ---

def test_user_can_read_own_profile(client):
    token = login(client, register(client))["access_token"]
    assert client.get(f"/api/users/{user_id_of(client, token)}", headers=bearer(token)).status_code == 200


def test_user_cannot_read_another_users_profile(client):
    alice = login(client, register(client))["access_token"]
    bob_id = user_id_of(client, login(client, register(client))["access_token"])
    r = client.get(f"/api/users/{bob_id}", headers=bearer(alice))
    assert r.status_code == 403


def test_user_cannot_edit_another_users_profile(client):
    alice = login(client, register(client))["access_token"]
    bob_id = user_id_of(client, login(client, register(client))["access_token"])
    r = client.patch(f"/api/users/{bob_id}", headers=bearer(alice), json={"display_name": "Hacked"})
    assert r.status_code == 403


def test_nonexistent_id_gives_403_not_404_to_strangers(client):
    alice = login(client, register(client))["access_token"]
    assert client.get(f"/api/users/{uuid.uuid4()}", headers=bearer(alice)).status_code == 403


def test_regular_user_cannot_use_admin_api(client):
    token = login(client, register(client))["access_token"]
    assert client.get("/api/admin/users", headers=bearer(token)).status_code == 403


def test_bootstrap_admin_can_change_roles(tmp_path):
    from tests.conftest import RELAXED_LIMITS, build_client

    with build_client(tmp_path, bootstrap_admin_email="root@example.com",
                      bootstrap_admin_password="admin-password-123", **RELAXED_LIMITS) as c:
        admin = c.post("/api/auth/login", json={"email": "root@example.com", "password": "admin-password-123"}).json()
        user_token = login(c, register(c))["access_token"]
        user_id = user_id_of(c, user_token)

        r = c.patch(f"/api/admin/users/{user_id}/role", headers=bearer(admin["access_token"]), json={"role": "IAM_ADMIN"})
        assert r.status_code == 200 and r.json()["role"] == "IAM_ADMIN"

        admin_id = user_id_of(c, admin["access_token"])
        r = c.patch(f"/api/admin/users/{admin_id}/role", headers=bearer(admin["access_token"]), json={"role": "USER"})
        assert r.status_code == 409


# --- authentication / JWT ---

def test_request_without_token_is_rejected(client):
    r = client.get("/api/users/me")
    assert r.status_code == 401
    assert r.headers["WWW-Authenticate"].startswith("Bearer")


def test_unsigned_alg_none_token_is_rejected(client):
    token = f"{_b64({'alg': 'none', 'typ': 'JWT'})}.{_b64(_claims())}."
    assert client.get("/api/admin/users", headers=bearer(token)).status_code == 401


def test_token_signed_by_another_key_is_rejected(client):
    attacker_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    forged = jwt.encode(_claims(), attacker_key, algorithm="RS256")
    assert client.get("/api/admin/users", headers=bearer(forged)).status_code == 401


def test_hs256_key_confusion_is_rejected(client):
    # Classic attack: sign with HS256 using the server's PUBLIC key as the HMAC secret.
    from cryptography.hazmat.primitives import serialization

    public_pem = client.app.state.signing_key.public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    header = {"alg": "HS256", "typ": "JWT"}
    import hashlib
    import hmac

    signing_input = f"{_b64(header)}.{_b64(_claims())}"
    sig = base64.urlsafe_b64encode(hmac.new(public_pem, signing_input.encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
    assert client.get("/api/admin/users", headers=bearer(f"{signing_input}.{sig}")).status_code == 401


def test_expired_token_is_rejected(client):
    key = client.app.state.signing_key.private_key
    token = jwt.encode(_claims(exp=int(time.time()) - 10), key, algorithm="RS256")
    assert client.get("/api/users/me", headers=bearer(token)).status_code == 401


def test_token_for_another_audience_is_rejected(client):
    key = client.app.state.signing_key.private_key
    token = jwt.encode(_claims(aud="some-other-service"), key, algorithm="RS256")
    assert client.get("/api/users/me", headers=bearer(token)).status_code == 401


def test_wrong_password_and_unknown_email_look_identical(client):
    email = register(client)
    wrong = client.post("/api/auth/login", json={"email": email, "password": "wrong-password-123"})
    unknown = client.post("/api/auth/login", json={"email": "nobody@example.com", "password": "wrong-password-123"})
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json() == {"error": "invalid_credentials"}


def test_register_does_not_reveal_existing_accounts(client):
    email = register(client)
    r = client.post("/api/auth/register", json={"email": email, "password": PASSWORD, "display_name": "Again"})
    assert r.status_code == 202


def test_access_token_is_dead_after_logout(client):
    tokens = login(client, register(client))
    r = client.post("/api/auth/logout", headers=bearer(tokens["access_token"]),
                    json={"refresh_token": tokens["refresh_token"]})
    assert r.status_code == 204
    assert client.get("/api/users/me", headers=bearer(tokens["access_token"])).status_code == 401
    assert client.post("/api/auth/refresh", json={"refresh_token": tokens["refresh_token"]}).status_code == 401


def test_reusing_a_refresh_token_revokes_the_whole_family(client):
    first = login(client, register(client))["refresh_token"]
    r = client.post("/api/auth/refresh", json={"refresh_token": first})
    assert r.status_code == 200
    second = r.json()["refresh_token"]

    assert client.post("/api/auth/refresh", json={"refresh_token": first}).status_code == 401   # replay = theft signal
    assert client.post("/api/auth/refresh", json={"refresh_token": second}).status_code == 401  # whole family revoked


def test_jwks_exposes_only_the_public_key(client):
    keys = client.get("/.well-known/jwks.json").json()["keys"]
    assert len(keys) == 1
    assert keys[0]["kty"] == "RSA" and keys[0]["alg"] == "RS256"
    assert "d" not in keys[0] and "p" not in keys[0]  # no private components


def test_token_contains_no_pii(client):
    email = register(client)
    token = login(client, email)["access_token"]
    claims = jwt.decode(token, options={"verify_signature": False})
    assert email not in json.dumps(claims)
    assert set(claims) == {"iss", "aud", "sub", "iat", "nbf", "exp", "jti", "roles"}


# --- input validation ---

def test_register_rejects_unknown_fields_mass_assignment(client):
    r = client.post("/api/auth/register", json={
        "email": f"mallory-{uuid.uuid4()}@example.com", "password": PASSWORD,
        "display_name": "Mallory", "role": "IAM_ADMIN"})
    assert r.status_code == 400
    assert "role" in r.json()["fields"]


def test_profile_update_cannot_change_role(client):
    token = login(client, register(client))["access_token"]
    uid = user_id_of(client, token)
    r = client.patch(f"/api/users/{uid}", headers=bearer(token), json={"display_name": "Alice", "role": "IAM_ADMIN"})
    assert r.status_code == 400


def test_register_validates_input(client):
    r = client.post("/api/auth/register", json={"email": "not-an-email", "password": "short", "display_name": "<script>"})
    assert r.status_code == 400
    assert r.json()["fields"] == ["display_name", "email", "password"]


def test_errors_do_not_echo_input(client):
    r = client.post("/api/auth/register", json={"email": "x", "password": "<script>alert(1)</script>", "display_name": "A"})
    assert "<script>" not in r.text


def test_security_headers_present(client):
    r = client.get("/.well-known/jwks.json")
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert "default-src 'none'" in r.headers["Content-Security-Policy"]

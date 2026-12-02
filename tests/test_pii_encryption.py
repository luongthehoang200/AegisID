"""PII at rest: emails are envelope-encrypted, bound to their row, and found through a blind index."""

import sqlite3
import uuid

import pytest

from app.security.pii import PiiDecryptionError, PiiVault, email_context, generate_key, parse_key
from tests.conftest import bearer, login, register, user_id_of


def _vault(master: str | None = None, index: str | None = None, retired: tuple[str, ...] = ()) -> PiiVault:
    return PiiVault(
        parse_key(master or generate_key(), "m"),
        parse_key(index or generate_key(), "i"),
        tuple(parse_key(k, "r") for k in retired),
    )


def test_database_never_holds_the_plaintext_email(client, tmp_path):
    email = register(client, "Alice.Private@Example.com")
    token = login(client, email)["access_token"]
    assert client.get("/api/users/me", headers=bearer(token)).json()["email"] == "alice.private@example.com"

    dump = "\n".join(sqlite3.connect(tmp_path / "test.db").iterdump()).lower()
    assert "alice.private" not in dump
    assert "example.com" not in dump


def test_login_is_case_insensitive_through_the_blind_index(client):
    register(client, "Bob@Example.com")
    assert client.post(
        "/api/auth/login", json={"email": "  bob@EXAMPLE.com", "password": "correct-horse-battery"}
    ).status_code == 200


def test_same_email_cannot_register_twice(client, tmp_path):
    register(client, "carol@example.com")
    register(client, "CAROL@example.com")  # still 202: no account enumeration
    count = sqlite3.connect(tmp_path / "test.db").execute("select count(*) from users").fetchone()[0]
    assert count == 1


def test_ciphertext_is_bound_to_its_row():
    vault = _vault()
    alice, mallory = uuid.uuid4(), uuid.uuid4()
    token = vault.encrypt("alice@example.com", email_context(alice))
    # An attacker with database write access copies Alice's ciphertext into their own row.
    with pytest.raises(PiiDecryptionError):
        vault.decrypt(token, email_context(mallory))


def test_tampered_ciphertext_is_rejected():
    vault = _vault()
    ctx = email_context(uuid.uuid4())
    token = vault.encrypt("alice@example.com", ctx)
    flipped = token[:-3] + ("A" if token[-3] != "A" else "B") + token[-2:]
    with pytest.raises(PiiDecryptionError):
        vault.decrypt(flipped, ctx)


def test_each_value_gets_its_own_data_key():
    vault = _vault()
    ctx = email_context(uuid.uuid4())
    assert vault.encrypt("same@example.com", ctx) != vault.encrypt("same@example.com", ctx)


def test_master_key_rotation_rewraps_without_reencrypting_data():
    old_key, new_key, index_key = generate_key(), generate_key(), generate_key()
    ctx = email_context(uuid.uuid4())
    token = _vault(old_key, index_key).encrypt("alice@example.com", ctx)

    rotated = _vault(new_key, index_key, retired=(old_key,))
    assert rotated.decrypt(token, ctx) == "alice@example.com"  # old rows still readable
    rewrapped = rotated.rewrap(token)
    assert rewrapped.split(":")[3] == token.split(":")[3]  # data ciphertext unchanged

    # Once every row is re-wrapped, the old key can be destroyed.
    assert _vault(new_key, index_key).decrypt(rewrapped, ctx) == "alice@example.com"
    with pytest.raises(PiiDecryptionError):
        _vault(new_key, index_key).decrypt(token, ctx)


def test_blind_index_depends_on_its_key():
    a, b = _vault(), _vault()
    assert a.blind_index("x@example.com") == a.blind_index(" X@Example.com ")
    assert a.blind_index("x@example.com") != b.blind_index("x@example.com")


def test_index_key_must_differ_from_master_key():
    key = parse_key(generate_key(), "k")
    with pytest.raises(ValueError):
        PiiVault(key, key)


def test_admin_list_returns_decrypted_emails(tmp_path):
    from tests.conftest import RELAXED_LIMITS, build_client

    with build_client(
        tmp_path,
        bootstrap_admin_email="root@example.com",
        bootstrap_admin_password="admin-password-123",
        **RELAXED_LIMITS,
    ) as c:
        register(c, "dave@example.com")
        admin = c.post("/api/auth/login", json={"email": "root@example.com", "password": "admin-password-123"})
        emails = {u["email"] for u in c.get("/api/admin/users", headers=bearer(admin.json()["access_token"])).json()}
        assert emails == {"root@example.com", "dave@example.com"}
        assert user_id_of(c, admin.json()["access_token"])

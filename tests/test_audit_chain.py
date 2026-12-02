"""Tamper-evident audit log: edits, deletions and reordering are detected; tail truncation is not."""

import json
import logging
import secrets

import pytest

from app import audit
from app.audit_verify import main as verify_cli
from tests.conftest import bearer, login, register

KEY = secrets.token_bytes(32)


@pytest.fixture
def chain_lines(caplog):
    audit.configure(KEY)
    caplog.set_level(logging.INFO, logger="audit")
    for i in range(5):
        audit.record("login", "failure", principal=f"user-{i}", reason="bad_credentials")
    return [f"INFO audit {r.getMessage()}" for r in caplog.records if r.name == "audit"]


def test_intact_log_verifies(chain_lines):
    assert audit.verify(chain_lines, KEY) == (5, [])


def test_edited_entry_is_detected(chain_lines):
    entry = json.loads(chain_lines[2].split(" ", 2)[2])
    entry["outcome"] = "success"  # attacker hides a failed login
    chain_lines[2] = "INFO audit " + json.dumps(entry)
    _, problems = audit.verify(chain_lines, KEY)
    assert any("MAC mismatch" in p for p in problems)


def test_deleted_entry_is_detected(chain_lines):
    del chain_lines[1]
    _, problems = audit.verify(chain_lines, KEY)
    assert any("expected seq 2" in p for p in problems)


def test_reordered_entries_are_detected(chain_lines):
    chain_lines[1], chain_lines[2] = chain_lines[2], chain_lines[1]
    assert audit.verify(chain_lines, KEY)[1]


def test_recomputing_the_chain_needs_the_key(chain_lines):
    # Attacker rewrites an entry and re-MACs the whole chain with a key of their own.
    forged_key = secrets.token_bytes(32)
    forged, prev = [], audit.GENESIS
    for line in chain_lines:
        e = json.loads(line.split(" ", 2)[2])
        e.pop("mac")
        e["prev"] = prev
        if e["seq"] == 3:
            e["outcome"] = "success"
        e["mac"] = prev = audit._mac(forged_key, e)
        forged.append(json.dumps(e))
    assert len(audit.verify(forged, KEY)[1]) == 5


def test_tail_truncation_is_a_known_limit(chain_lines):
    # Documented limitation: cutting the newest entries leaves a valid chain. Mitigated by shipping
    # the log to append-only storage in real time.
    assert audit.verify(chain_lines[:3], KEY) == (3, [])


def test_api_events_are_chained_and_contain_no_pii(client, caplog):
    caplog.set_level(logging.INFO, logger="audit")
    email = register(client, "frank@example.com")
    token = login(client, email)["access_token"]
    client.get("/api/users/00000000-0000-0000-0000-000000000000", headers=bearer(token))  # 403, audited
    lines = [r.getMessage() for r in caplog.records if r.name == "audit"]
    assert len(lines) >= 3
    assert all("frank" not in line and token not in line for line in lines)
    entries = [json.loads(line) for line in lines]
    assert [e["seq"] for e in entries] == list(range(entries[0]["seq"], entries[0]["seq"] + len(entries)))


def test_verify_cli_exit_codes(chain_lines, tmp_path, monkeypatch, capsys):
    import base64

    log = tmp_path / "app.log"
    log.write_text("\n".join(["INFO uvicorn started", *chain_lines]) + "\n")
    monkeypatch.setenv("AUDIT_CHAIN_KEY", base64.b64encode(KEY).decode())
    assert verify_cli(["x", str(log)]) == 0
    log.write_text("\n".join(chain_lines[:2] + chain_lines[3:]) + "\n")
    assert verify_cli(["x", str(log)]) == 1
    assert "problem" in capsys.readouterr().out

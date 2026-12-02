"""Structured, tamper-evident audit trail for security decisions, plus Prometheus counters.

Logs user IDs, never names, emails, passwords or tokens (data minimization). Each event is one JSON
line, so attacker-controlled values cannot forge extra log lines.

Tamper evidence: every entry carries its process's chain id, a sequence number, the MAC of the
previous entry, and its own HMAC-SHA256 over all of that (key: AUDIT_CHAIN_KEY, kept outside the
log pipeline). Editing, deleting, inserting or reordering entries breaks the chain, and without the
key an attacker cannot recompute it. `python -m app.audit_verify <log file>` checks a log.

Limit: dropping the newest entries (cutting the tail) leaves a valid shorter chain. Shipping the
"audit" logger to append-only storage in real time (e.g. CloudWatch Logs, S3 Object Lock) closes
that gap: the attacker would have to beat the shipper.
"""

import hashlib
import hmac
import json
import logging
import secrets
import threading
import uuid
from collections.abc import Iterable
from datetime import UTC, datetime

from fastapi import Request
from prometheus_client import Counter

SECURITY_EVENTS = Counter(
    "aegis_security_events", "Security decisions by event and outcome", ["event", "outcome"]
)
DENYLIST_ERRORS = Counter(
    "aegis_denylist_errors", "Token denylist lookups that failed because Redis was unreachable"
)

_log = logging.getLogger("audit")
GENESIS = "0" * 64


def _canonical(entry: dict) -> bytes:
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def _mac(key: bytes, entry: dict) -> str:
    return hmac.new(key, _canonical(entry), hashlib.sha256).hexdigest()


class AuditChain:
    """One hash chain per process. Instances never share a chain, so there is no cross-instance lock;
    the verifier checks each chain id separately."""

    def __init__(self, key: bytes):
        self._key = key
        self._lock = threading.Lock()
        self.chain_id = uuid.uuid4().hex[:16]
        self._seq = 0
        self._prev = GENESIS

    def append(self, entry: dict) -> dict:
        # Seal and write under one lock, so log order always matches sequence order.
        with self._lock:
            self._seq += 1
            sealed = {**entry, "chain": self.chain_id, "seq": self._seq, "prev": self._prev}
            sealed["mac"] = _mac(self._key, sealed)
            self._prev = sealed["mac"]
            _log.info(_canonical(sealed).decode())
            return sealed


_chain = AuditChain(secrets.token_bytes(32))


def configure(key: bytes | None) -> None:
    """Called by the app factory. No key = ephemeral key: the chain still detects reordering within
    a run, but nobody can verify it later. Development only."""
    global _chain
    if key is None:
        _log.warning("AUDIT_CHAIN_KEY not set: audit log is chained with an ephemeral key (dev only)")
        key = secrets.token_bytes(32)
    _chain = AuditChain(key)


def client_ip(request: Request | None) -> str:
    if request is None or request.client is None:
        return "-"
    return request.client.host


def record(
    event: str,
    outcome: str,
    *,
    principal: str | None = None,
    reason: str | None = None,
    request: Request | None = None,
) -> dict:
    SECURITY_EVENTS.labels(event=event, outcome=outcome).inc()
    return _chain.append(
        {
            "ts": datetime.now(UTC).isoformat(),
            "event": event,
            "outcome": outcome,
            "principal": principal or "anonymous",
            "reason": reason,
            "method": request.method if request else None,
            "path": request.url.path[:200] if request else None,
            "ip": client_ip(request),
        }
    )


def verify(lines: Iterable[str], key: bytes) -> tuple[int, list[str]]:
    """Checks every chain found in the log lines. Returns (entries checked, problems).
    Lines that are not audit entries (other loggers, prefixes like "INFO audit") are skipped."""
    state: dict[str, tuple[int, str]] = {}  # chain id -> (last seq, last mac)
    problems: list[str] = []
    count = 0
    for line_no, line in enumerate(lines, 1):
        start = line.find("{")
        if start < 0:
            continue
        try:
            entry = json.loads(line[start:])
        except json.JSONDecodeError:
            continue
        if not isinstance(entry, dict) or "chain" not in entry or "mac" not in entry:
            continue
        count += 1
        chain, seq, prev, mac = entry["chain"], entry.get("seq"), entry.get("prev"), entry.pop("mac")
        if not hmac.compare_digest(_mac(key, entry), str(mac)):
            problems.append(f"line {line_no}: chain {chain} seq {seq}: MAC mismatch (entry modified or wrong key)")
            continue
        last_seq, last_mac = state.get(chain, (0, GENESIS))
        if seq != last_seq + 1:
            problems.append(f"line {line_no}: chain {chain}: expected seq {last_seq + 1}, found {seq} (entries missing or reordered)")
        elif prev != last_mac:
            problems.append(f"line {line_no}: chain {chain} seq {seq}: previous-MAC link broken")
        state[chain] = (seq, mac)
    return count, problems

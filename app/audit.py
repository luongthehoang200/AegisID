"""Structured audit trail for security decisions, plus Prometheus counters.

Logs user IDs, never names, emails, passwords or tokens (data minimization). Each event is one JSON
line, so attacker-controlled values cannot forge extra log lines. Ship the "audit" logger to
append-only storage in production.
"""

import json
import logging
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
) -> None:
    SECURITY_EVENTS.labels(event=event, outcome=outcome).inc()
    _log.info(
        json.dumps(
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
    )

"""Verify a tamper-evident audit log.

    AUDIT_CHAIN_KEY=<base64 key> python -m app.audit_verify app.log

Exit code 0 = every chain intact, 1 = tampering detected, 2 = usage error.
"""

import os
import sys

from app.audit import verify
from app.security.pii import parse_key


def main(argv: list[str]) -> int:
    if len(argv) != 2 or not os.environ.get("AUDIT_CHAIN_KEY"):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    key = parse_key(os.environ["AUDIT_CHAIN_KEY"], "AUDIT_CHAIN_KEY")
    with open(argv[1], encoding="utf-8") as f:
        count, problems = verify(f, key)
    for problem in problems:
        print(problem)
    print(f"{count} audit entries checked, {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

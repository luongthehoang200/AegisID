# AegisID

[![ci](https://github.com/luongthehoang200/AegisID/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/luongthehoang200/AegisID/actions/workflows/ci.yml)

A hardened identity and access management (IAM) API in Python. It provides:

- **Authentication:** JWT login with TOTP multi-factor and per-account brute-force back-off.
- **Authorization:** object-level checks on every resource.
- **Privacy:** personal data encrypted at rest, plus data export and account deletion.
- **Audit:** a tamper-evident audit log.
- **Rate limiting:** distributed, backed by Redis.
- **Pipeline:** CI/CD with security gates, and a signed release image.
- **Monitoring:** Prometheus and Grafana.

> Personal portfolio project. It re-creates, from scratch, the kind of IAM service I worked on during my
> Security Platform internship. It contains no employer code or data.

## Tech stack

| Layer | Technology |
| --- | --- |
| API | Python 3.12, FastAPI, Uvicorn |
| Auth | PyJWT (RS256 only), Argon2id password hashing, TOTP MFA (pyotp, RFC 6238) |
| Privacy | AES-256-GCM envelope encryption (`cryptography`), HMAC-SHA256 blind index |
| Validation | Pydantic v2 with `extra="forbid"` (unknown fields rejected) |
| Rate limiting | Redis token bucket (atomic Lua script), per IP + per user + per account back-off |
| Data | PostgreSQL 16, SQLAlchemy 2.0, Alembic migrations |
| Tests | pytest, FastAPI TestClient, fakeredis (runs the real Lua script), k6 load test |
| CI/CD | GitHub Actions, Docker, Docker Compose, Semgrep, Gitleaks, pip-audit, Trivy, syft SBOM, cosign, GHCR |
| Observability | prometheus-client, Prometheus, Grafana (CloudWatch data source for AWS) |

## How a request is checked

```
client ─► rate limit (per IP; strict on /api/auth/**)                  ──► 429
       ─► JWT: RS256 signature, exp, nbf, iss, aud, required claims,
              jti denylist + per-user revocation cutoff                 ──► 401
       ─► rate limit (per user)                                         ──► 429
       ─► require_admin / authorize_self_or_admin (ownership check)     ──► 403
       ─► Pydantic validation of the request body                      ──► 400
       ─► route + Postgres (SQLAlchemy, parameterized queries)
login:  per-account back-off ─► Argon2id ─► TOTP / recovery code (if MFA is on)
every 401 / 403 / 429 / login / role, MFA, export, deletion ─► HMAC-chained audit log + metrics
```

## API

| Method | Path | Auth | Notes |
| --- | --- | --- | --- |
| POST | `/api/auth/register` | none | Always 202, so it can't be used to discover accounts |
| POST | `/api/auth/login` | none | 15-min access token + refresh token. With MFA on, send `otp` too |
| POST | `/api/auth/refresh` | none | Rotates the refresh token; replaying an old one revokes the session |
| POST | `/api/auth/logout` | Bearer | Denylists the access token, revokes the refresh family |
| GET | `/.well-known/jwks.json` | none | Public key for other services |
| GET | `/api/users/me` | Bearer | |
| GET | `/api/users/me/export` | Bearer | Everything stored about you (right of access) |
| DELETE | `/api/users/me` | Bearer + password | Deletes the account and kills every token immediately (right to erasure) |
| DELETE | `/api/users/me/sessions` | Bearer | Sign out everywhere |
| POST | `/api/users/me/mfa/setup` | Bearer + password | New TOTP secret + `otpauth://` URI for the authenticator app |
| POST | `/api/users/me/mfa/enable` | Bearer | Confirm a code; returns 10 one-time recovery codes once |
| POST | `/api/users/me/mfa/disable` | Bearer + password + code | |
| GET / PATCH | `/api/users/{user_id}` | Bearer | Owner or IAM_ADMIN only |
| GET | `/api/admin/users` | IAM_ADMIN | Paged, max 100 |
| PATCH | `/api/admin/users/{user_id}/role` | IAM_ADMIN | Audited; admins can't change their own role |

## Privacy and data protection

- **Emails are never stored in plaintext.** Each value is encrypted with AES-256-GCM under its own
  random data key, and that key is wrapped by a master key (the AWS KMS `GenerateDataKey` pattern).
  - Ciphertexts are bound to their row, so a copied ciphertext won't decrypt in another user's row.
  - Rotating the master key only re-wraps the small data keys (`PiiVault.rewrap`); the data itself
    is not re-encrypted.
- **Lookups use a blind index.** Login finds users by `HMAC(blind-index key, email)`, which uses a
  separate key.
- **Secrets are stored as hashes or encrypted.**
  - Passwords: Argon2id.
  - Refresh tokens and recovery codes: SHA-256 hashes.
  - TOTP secrets: envelope-encrypted, like emails.
- **Data minimization.**
  - Tokens carry only the user id, roles and `jti`.
  - The audit log has ids, no names or emails.
  - The data export leaves out credential hashes.
- **Erasure is immediate.** Deleting an account revokes every outstanding access token at once,
  through a per-user cutoff in Redis, instead of letting them live until they expire.

## Tamper-evident audit log

- **What each entry carries:** its process's chain id, a sequence number, the previous entry's MAC,
  and its own HMAC-SHA256 under `AUDIT_CHAIN_KEY`.
- **What is detected:** editing, deleting, inserting or reordering entries breaks the chain.
  Without the key, an attacker can't recompute it.
- **Verifying a log:**
  ```bash
  AUDIT_CHAIN_KEY=... python -m app.audit_verify app.log   # exit 1 if tampered
  ```
- **Limit:** cutting the newest entries is not detectable from the chain alone. Shipping the log to
  append-only storage in real time closes that gap.

## Run the tests (no Docker needed)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
pytest -q
```

The 71 tests check the security claims directly, including:

- **Tokens:** `alg:none`, foreign-key, HS256 key-confusion, expired and wrong-audience tokens are
  rejected. Logout kills the access token, refresh-token replay revokes the session, and tokens
  carry no PII.
- **Authorization:** IDOR is blocked and mass assignment is rejected.
- **Privacy:** no plaintext email reaches the database, ciphertexts can't be swapped between rows,
  key rotation works, and a deleted account's tokens die at once.
- **MFA:** TOTP codes can't be replayed and recovery codes work once.
- **Back-off:** it also throttles unknown emails, so it reveals nothing about which accounts exist.
- **Audit:** tampering with the log is detected.
- **Redis outage:** login fails closed; everything else fails open.

Mutation checks: disabling the ownership check, the TOTP replay guard or the login back-off each
makes tests fail.

## Run the full stack

Requires Docker.

```bash
cp .env.example .env          # then change the passwords and generate the keys
docker compose up -d --build
```

- API: http://127.0.0.1:8080
- Grafana: http://127.0.0.1:3000 (admin / `GRAFANA_ADMIN_PASSWORD`), dashboard "AegisID: traffic and security"
- Prometheus: http://127.0.0.1:9090 (alerts under *Alerts*)

The container runs `alembic upgrade head`, then serves with Uvicorn as a non-root user on a read-only filesystem.

```bash
curl -s -X POST localhost:8080/api/auth/register -H 'Content-Type: application/json' \
  -d '{"email":"alice@example.com","password":"correct-horse-battery","display_name":"Alice"}'

TOKEN=$(curl -s -X POST localhost:8080/api/auth/login -H 'Content-Type: application/json' \
  -d '{"email":"alice@example.com","password":"correct-horse-battery"}' | jq -r .access_token)

curl -s localhost:8080/api/users/me -H "Authorization: Bearer $TOKEN"
```

### Keys

| Variable | Purpose | If empty |
| --- | --- | --- |
| `JWT_PRIVATE_KEY_PATH` | RSA key that signs access tokens | Temporary key; tokens die on restart |
| `PII_MASTER_KEY` | Wraps the per-value data keys | Temporary key; stored emails become unreadable after a restart |
| `BLIND_INDEX_KEY` | HMAC key for email lookups (must differ from the master key) | Temporary key |
| `AUDIT_CHAIN_KEY` | HMAC key for the audit chain; needed to verify the log | Temporary key; the log can't be verified later |
| `PII_RETIRED_MASTER_KEYS` | Old master keys, decrypt-only, during rotation | |

Generate the 32-byte keys with
`python -c "import base64,secrets;print(base64.b64encode(secrets.token_bytes(32)).decode())"` and the
signing key with `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out keys/private.pem`.
The migration that encrypts existing emails refuses to run without real keys. On AWS, keep the
master key in KMS and the rest in Secrets Manager, not in env files.

### Behind a load balancer

Uvicorn runs with `--no-proxy-headers`, so `X-Forwarded-For` is ignored and rate limits key on the
real TCP peer. Only turn proxy headers on (`--proxy-headers --forwarded-allow-ips=<LB range>`) when the
load balancer is the only way in (e.g. the app's Security Group admits only the ALB). Otherwise
anyone can spoof their IP and dodge the per-IP limits.

## CI/CD pipeline

`.github/workflows/ci.yml` runs on every PR, every push to `main`, and weekly. The weekly run
catches new CVEs in versions that were clean when they were pinned.

1. **Semgrep** (`p/python`, `p/owasp-top-ten`, `p/secrets` + custom rules in `.semgrep/`): blocks on ERROR.
2. **Gitleaks**: secret scan of the full history.
3. **Tests + pip-audit**: the pytest suite, then a known-vulnerable-dependency check.
4. **Image**: Docker build tagged with the commit SHA.
   - **Trivy** scans it for CVEs and blocks on fixable High/Critical ones.
   - **syft** generates an SPDX SBOM.
   - A Docker Compose smoke test registers, logs in and calls a protected endpoint against real
     Postgres and Redis.
5. **Load test (k6)**: latency of authenticated reads and the share of a credential-stuffing flood
   that gets blocked. Thresholds fail the job, and the results appear in the run summary.
   First run (single instance, GitHub-hosted runner, 2026-12-01):

   | Scenario | Result |
   | --- | --- |
   | `GET /api/users/me`, 8 req/s, 30 s | p50 4.9 ms, p95 5.4 ms, p99 6.5 ms, 0% errors |
   | Wrong-password flood, 30 req/s from one IP, 10 s | 96.7% blocked with 429 |
6. **Publish** (main only): push the immutable SHA-tagged image to GHCR, sign it with **keyless
   cosign**, and attach the SBOM as a signed attestation. Rollback = redeploy the previous SHA.

Supply chain:
- Every action and container is pinned to a commit SHA or image digest. A tag can be moved or deleted
  upstream (this repo's Trivy step broke when its tag disappeared); a SHA can't.
- Checkouts don't persist the token.
- Workflow values reach shell steps only through `env:`.

Custom Semgrep rules catch the mistakes this service cares about most: a `{..._id}` route with no
authorization dependency, decoding a JWT without verification (or with HS256 / `none`), and logging
tokens or passwords.

## Design decisions

| Decision | Chosen | Instead of | Why |
| --- | --- | --- | --- |
| Framework | FastAPI | Flask, Django REST | Typed request models give validation for free; dependencies make auth checks explicit per route |
| Token | Stateless RS256 JWT, 15 min | Server sessions, opaque + introspection | Other services verify locally with the public key; no IAM call per request |
| Revocation | Short TTL + jti denylist + per-user cutoff + refresh rotation | Long-lived JWTs | JWTs can't be recalled; this bounds and closes the gap |
| Signing | RS256, algorithm pinned | HS256 | Verifiers hold only the public key, so a compromised service can't mint tokens |
| Passwords | Argon2id | bcrypt | Memory-hard, OWASP's first choice, no 72-byte input limit |
| PII at rest | App-level envelope encryption + blind index | Disk / database encryption only | Disk encryption doesn't help when the database itself, a backup or a SQL dump leaks |
| MFA | TOTP + recovery codes | SMS codes | No SIM-swap risk, works offline, no third-party provider |
| Brute force | Per-account progressive delay | Hard lockout after N failures | A hard lock lets anyone lock any user out; a capped delay only slows guessing |
| Audit integrity | HMAC chain per process | Plain logs; a database table with a global lock | Detects tampering without cross-instance coordination; append-only storage covers the tail |
| AuthZ | Role checks + per-object ownership checks | Role checks only | A valid token is not enough; you must own the object (BOLA/IDOR) |
| Rate limit | Redis token bucket, per IP before auth and per user after | In-memory, or per IP only | In-memory multiplies the limit by the instance count; office NAT puts many users on one IP |
| Redis outage | Fail closed on `/api/auth/**`, open elsewhere | One policy for all | Protects login from stuffing without taking the whole API down |
| SAST | Semgrep on every PR | Bandit, CodeQL | Seconds per run, custom rules in YAML; CodeQL is a good nightly addition |
| Dependency updates | SHA pins + weekly scan, bumped by hand | Dependabot PRs | Every bump is reviewed like code; no bot opens surprise major-version PRs |
| Deploy unit | Docker Compose | Kubernetes | One file runs the same stack on a laptop, in CI and on a VM; K8s is overkill for one service |

## Threat model and limitations

[THREAT_MODEL.md](THREAT_MODEL.md) walks through STRIDE: every threat, its control, and the test
that proves the control works. Main residual risks:

- Revoked access tokens still work for up to 15 minutes if Redis is down: the denylist fails open,
  and that raises an alert.
- Keys come from environment variables. In production they belong in KMS or Secrets Manager.
- No email verification and no service-to-service mTLS yet.

The plan is in [ROADMAP.md](ROADMAP.md).

## Security

Found a vulnerability? Please report it privately. See [SECURITY.md](SECURITY.md).

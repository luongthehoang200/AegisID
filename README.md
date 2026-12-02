# AegisID

[![ci](https://github.com/luongthehoang200/AegisID/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/luongthehoang200/AegisID/actions/workflows/ci.yml)

A hardened identity and access management (IAM) API in Python: JWT authentication, object-level
authorization, strict input validation, distributed rate limiting, a security-gated CI/CD pipeline,
and Prometheus/Grafana monitoring.

> Personal portfolio project. It re-creates, from scratch, the kind of IAM service I worked on during my
> Security Platform internship. It contains no employer code or data.

## Tech stack

| Layer | Technology |
| --- | --- |
| API | Python 3.12, FastAPI, Uvicorn |
| Auth | PyJWT (RS256 only), cryptography, Argon2id password hashing |
| Validation | Pydantic v2 with `extra="forbid"` (unknown fields rejected) |
| Rate limiting | Redis token bucket (atomic Lua script), per IP + per user |
| Data | PostgreSQL 16, SQLAlchemy 2.0, Alembic migrations |
| Tests | pytest, FastAPI TestClient, fakeredis (runs the real Lua script) |
| CI/CD | GitHub Actions, Docker, Docker Compose, Semgrep, Gitleaks, pip-audit, Trivy, GHCR |
| Observability | prometheus-client, Prometheus, Grafana (CloudWatch data source for AWS) |

## How a request is checked

```
client ─► rate limit (per IP; strict on /api/auth/**)                  ──► 429
       ─► JWT: RS256 signature, exp, nbf, iss, aud, required claims,
              jti denylist                                              ──► 401
       ─► rate limit (per user)                                         ──► 429
       ─► require_admin / authorize_self_or_admin (ownership check)     ──► 403
       ─► Pydantic validation of the request body                      ──► 400
       ─► route + Postgres (SQLAlchemy, parameterized queries)
every 401 / 403 / 429 / login / role change ─► JSON audit log + aegis_security_events_total
```

## API

| Method | Path | Auth | Notes |
| --- | --- | --- | --- |
| POST | `/api/auth/register` | none | Always 202, so it can't be used to discover accounts |
| POST | `/api/auth/login` | none | 15-min access token + refresh token |
| POST | `/api/auth/refresh` | none | Rotates the refresh token; replaying an old one revokes the session |
| POST | `/api/auth/logout` | Bearer | Denylists the access token, revokes the refresh family |
| GET | `/.well-known/jwks.json` | none | Public key for other services |
| GET | `/api/users/me` | Bearer | |
| GET / PATCH | `/api/users/{user_id}` | Bearer | Owner or IAM_ADMIN only |
| GET | `/api/admin/users` | IAM_ADMIN | Paged, max 100 |
| PATCH | `/api/admin/users/{user_id}/role` | IAM_ADMIN | Audited; admins can't change their own role |

## Run the tests (no Docker needed)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
pytest -q
```

The 30 tests check the security claims directly: IDOR is blocked, `alg:none`, foreign-key, HS256
key-confusion, expired and wrong-audience tokens are rejected, mass assignment is rejected, logout kills
the access token, refresh-token replay revokes the session, tokens carry no PII, login is throttled, and
a Redis outage fails closed on login but open everywhere else.

## Run the full stack

Requires Docker.

```bash
cp .env.example .env          # then change the passwords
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

### Persistent signing key

Without a key the app generates a temporary one at startup (tokens die on restart). For a stable key:

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out keys/private.pem
```

and set `JWT_PRIVATE_KEY_PATH=/run/secrets/jwt/private.pem` in `.env`. On AWS, keep the key in
Secrets Manager or KMS, not on disk.

### Behind a load balancer

Uvicorn runs with `--no-proxy-headers`, so `X-Forwarded-For` is ignored and rate limits key on the
real TCP peer. Only turn proxy headers on (`--proxy-headers --forwarded-allow-ips=<LB range>`) when the
load balancer is the only way in (e.g. the app's Security Group admits only the ALB). Otherwise
anyone can spoof their IP and dodge the per-IP limits.

## CI/CD pipeline

`.github/workflows/ci.yml` runs on every PR and push to `main`:

1. **Semgrep** (`p/python`, `p/owasp-top-ten`, `p/secrets` + custom rules in `.semgrep/`): blocks on ERROR.
2. **Gitleaks**: secret scan of the full history.
3. **Tests + pip-audit**: the pytest suite, then a known-vulnerable-dependency check.
4. **Image**: Docker build tagged with the commit SHA, **Trivy** CVE scan (blocks on fixable High/Critical),
   then a Docker Compose smoke test that registers, logs in and calls a protected endpoint against
   real Postgres and Redis.
5. **Publish** (main only): push the immutable SHA-tagged image to GHCR. Rollback = redeploy the previous SHA.

Custom Semgrep rules catch the mistakes this service cares about most: a `{..._id}` route with no
authorization dependency, decoding a JWT without verification (or with HS256 / `none`), and logging
tokens or passwords.

## Design decisions

| Decision | Chosen | Instead of | Why |
| --- | --- | --- | --- |
| Framework | FastAPI | Flask, Django REST | Typed request models give validation for free; dependencies make auth checks explicit per route |
| Token | Stateless RS256 JWT, 15 min | Server sessions, opaque + introspection | Other services verify locally with the public key; no IAM call per request |
| Revocation | Short TTL + jti denylist + refresh rotation | Long-lived JWTs | JWTs can't be recalled; this bounds and closes the gap |
| Signing | RS256, algorithm pinned | HS256 | Verifiers hold only the public key, so a compromised service can't mint tokens |
| Passwords | Argon2id | bcrypt | Memory-hard, OWASP's first choice, no 72-byte input limit |
| AuthZ | Role checks + per-object ownership checks | Role checks only | A valid token is not enough; you must own the object (BOLA/IDOR) |
| Rate limit | Redis token bucket, per IP before auth and per user after | In-memory, or per IP only | In-memory multiplies the limit by the instance count; office NAT puts many users on one IP |
| Redis outage | Fail closed on `/api/auth/**`, open elsewhere | One policy for all | Protects login from stuffing without taking the whole API down |
| SAST | Semgrep on every PR | Bandit, CodeQL | Seconds per run, custom rules in YAML; CodeQL is a good nightly addition |
| Deploy unit | Docker Compose | Kubernetes | One file runs the same stack on a laptop, in CI and on a VM; K8s is overkill for one service |

## Known limitations / next steps

- Access tokens stay valid until expiry if Redis is down (denylist fails open; this raises an alert).
- No MFA, email verification or account lockout yet. Rate limiting is the only brute-force control.
- Service-to-service mTLS and a policy engine (OPA/Cedar) would be the next steps toward Zero Trust.
- Pin GitHub Actions to commit SHAs and sign images (cosign) before using this in production.

The full plan is in [ROADMAP.md](ROADMAP.md).

## Security

Found a vulnerability? Please report it privately. See [SECURITY.md](SECURITY.md).

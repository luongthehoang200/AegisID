# AegisID

[![ci](https://github.com/luongthehoang200/AegisID/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/luongthehoang200/AegisID/actions/workflows/ci.yml)

A hardened identity and access management (IAM) API: JWT authentication, object-level authorization,
input validation, distributed rate limiting, a security-gated CI/CD pipeline, and Prometheus/Grafana monitoring.

> Personal portfolio project. It re-creates, from scratch, the kind of IAM service I worked on during my
> Security Platform internship. It contains no employer code or data.

## Tech stack

| Layer | Technology |
| --- | --- |
| API | Java 17, Spring Boot 3.3, Spring Web |
| Auth | Spring Security, OAuth2 Resource Server, JWT RS256 (Nimbus JOSE), BCrypt |
| Validation | Jakarta Bean Validation, strict JSON binding (unknown fields rejected) |
| Rate limiting | Redis token bucket (atomic Lua script), per IP + per user |
| Data | PostgreSQL 16, Spring Data JPA, Flyway |
| Tests | JUnit 5, Spring Security Test, Testcontainers |
| CI/CD | GitHub Actions, Docker, Docker Compose, Semgrep, Gitleaks, Trivy, GHCR |
| Observability | Micrometer, Spring Boot Actuator, Prometheus, Grafana (CloudWatch data source for AWS) |

## How a request is checked

```
client ─► rate limit (per IP; strict on /api/auth/**) ──► 429
       ─► JWT: RS256 signature, exp, nbf, iss, aud, jti denylist ──► 401
       ─► rate limit (per user) ──► 429
       ─► URL rules + @PreAuthorize ownership check ──► 403
       ─► Bean Validation on request DTOs ──► 400
       ─► service + Postgres (parameterized queries)
every 401 / 403 / 429 / login / role change ─► AUDIT log + aegis_security_events_total
```

## API

| Method | Path | Auth | Notes |
| --- | --- | --- | --- |
| POST | `/api/auth/register` | none | Always 202, so it can't be used to discover accounts |
| POST | `/api/auth/login` | none | Returns a 15-min access token + a refresh token |
| POST | `/api/auth/refresh` | none | Rotates the refresh token; replaying an old one revokes the session |
| POST | `/api/auth/logout` | Bearer | Denylists the access token, revokes the refresh family |
| GET | `/.well-known/jwks.json` | none | Public key for other services |
| GET | `/api/users/me` | Bearer | |
| GET / PATCH | `/api/users/{id}` | Bearer | Owner or IAM_ADMIN only |
| GET | `/api/admin/users` | IAM_ADMIN | Paged, max 100 |
| PATCH | `/api/admin/users/{id}/role` | IAM_ADMIN | Audited; admins can't change their own role |

## Run locally

Requires Docker.

```bash
cp .env.example .env          # then change the passwords
docker compose up -d --build
```

- API: http://127.0.0.1:8080
- Grafana: http://127.0.0.1:3000 (admin / `GRAFANA_ADMIN_PASSWORD`), dashboard "AegisID: traffic and security"
- Prometheus: http://127.0.0.1:9090 (alerts under *Alerts*)

Try it:

```bash
curl -s -X POST localhost:8080/api/auth/register -H 'Content-Type: application/json' \
  -d '{"email":"alice@example.com","password":"correct-horse-battery","displayName":"Alice"}'

TOKEN=$(curl -s -X POST localhost:8080/api/auth/login -H 'Content-Type: application/json' \
  -d '{"email":"alice@example.com","password":"correct-horse-battery"}' | jq -r .accessToken)

curl -s localhost:8080/api/users/me -H "Authorization: Bearer $TOKEN"
```

### Persistent signing key

Without a key the app generates a temporary one at startup (tokens die on restart). For a stable key:

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out keys/private.pem
openssl rsa -in keys/private.pem -pubout -out keys/public.pem
```

Then in `.env`:

```
JWT_PRIVATE_KEY_LOCATION=file:/run/secrets/jwt/private.pem
JWT_PUBLIC_KEY_LOCATION=file:/run/secrets/jwt/public.pem
```

On AWS, keep the key in Secrets Manager or KMS, not on disk.

## Tests

```bash
mvn verify     # needs Docker for Testcontainers
```

The integration tests check the security claims directly: IDOR is blocked, `alg:none` and foreign-key
tokens are rejected, mass assignment is rejected, logout kills the access token, refresh-token replay
revokes the session, and the 4th rapid login attempt gets 429.

## CI/CD pipeline

`.github/workflows/ci.yml` runs on every PR and push to `main`:

1. **Semgrep** (`p/java`, `p/owasp-top-ten`, `p/secrets` + custom rules in `.semgrep/`): blocks on ERROR.
2. **Gitleaks**: secret scan of the full history.
3. **Build and test**: `mvn verify` with Testcontainers.
4. **Image**: Docker build tagged with the commit SHA, **Trivy** CVE scan (blocks on fixable High/Critical),
   then a Docker Compose smoke test.
5. **Publish** (main only): push the immutable SHA-tagged image to GHCR. Rollback = redeploy the previous SHA.

Custom Semgrep rules catch the mistakes this service cares about most: a path-id endpoint without
`@PreAuthorize`, `permitAll()` on `/api/admin`, logging tokens or passwords, and HS256 or `none` JWT algorithms.

## Design decisions

| Decision | Chosen | Instead of | Why |
| --- | --- | --- | --- |
| Token | Stateless RS256 JWT, 15 min | Server sessions, opaque + introspection | Other services verify locally with the public key; no IAM call per request |
| Revocation | Short TTL + jti denylist + refresh rotation | Long-lived JWTs | JWTs can't be recalled; this bounds and closes the gap |
| Signing | RS256 | HS256 | Verifiers hold only the public key, so a compromised service can't mint tokens |
| AuthZ | Role rules + per-object ownership checks | Role checks only | A valid token is not enough; you must own the object (BOLA/IDOR) |
| Rate limit | Redis token bucket, per IP before auth and per user after | In-memory, or per IP only | In-memory multiplies the limit by the instance count; office NAT puts many users on one IP |
| Redis outage | Fail closed on `/api/auth/**`, open elsewhere | One policy for all | Protects login from stuffing without taking the whole API down |
| SAST | Semgrep on every PR | SonarQube / CodeQL | Seconds per run, custom rules in YAML; CodeQL is a good nightly addition |
| Deploy unit | Docker Compose | Kubernetes | One file runs the same stack on a laptop, in CI and on a VM; K8s is overkill for one service |

## Known limitations / next steps

- Access tokens stay valid until expiry if Redis is down (denylist fails open; this raises an alert).
- No MFA, email verification or account lockout yet. Rate limiting is the only brute-force control.
- Service-to-service mTLS and a policy engine (OPA/Cedar) would be the next steps toward Zero Trust.
- Pin GitHub Actions to commit SHAs and sign images (cosign) before using this in production.

## Security

Found a vulnerability? Please report it privately. See [SECURITY.md](SECURITY.md).

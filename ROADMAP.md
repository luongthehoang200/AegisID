# Roadmap

Planned improvements, in priority order. Each item lands as its own pull request.

## 1. Green CI end to end

The Docker image build and the Compose smoke test have only run in CI, never locally. Confirm the
`image` job passes on `main` and fix anything it surfaces, so the README badge stays green.

## 2. Privacy controls

- [ ] **Encrypt PII at rest.** Envelope encryption for `email` (a data key per record, wrapped by a
      master key: AWS KMS in production, a local key in tests). Login looks users up through an HMAC
      blind index of the email, so the database never holds the plaintext.
- [ ] **Data export and deletion.** `GET /api/users/me/export` returns everything stored about the
      caller. `DELETE /api/users/me` removes the account, revokes every token family and writes a
      tombstone to the audit log (GDPR / CCPA style).
- [ ] **Tamper-evident audit log.** Each entry carries the hash of the previous one, so editing or
      deleting a past entry breaks the chain. Add a verification command.

## 3. Supply-chain hardening

- [ ] Pin every GitHub Action to a full commit SHA.
- [ ] Generate an SBOM for the image (syft) and attach it to each build.
- [ ] Sign published images with cosign (keyless, GitHub OIDC).
- [ ] Enable Dependabot for pip, Docker and GitHub Actions.

## 4. Threat model

Add `THREAT_MODEL.md` using STRIDE: trust boundaries, each threat, its mitigation, and the test
that proves the mitigation works.

## 5. Account security

- [ ] TOTP multi-factor authentication with one-time recovery codes.
- [ ] Per-account progressive delay after repeated failed logins, on top of the per-IP limit
      (without allowing an attacker to lock real users out).

## 6. Load testing

k6 scripts for login and the rate limiter. Publish p50 / p99 latency and the share of requests the
limiter rejects under load.

## Later

- Fuzz the API from its OpenAPI schema with Schemathesis.
- Service-to-service mTLS and a policy engine (OPA or Cedar) toward Zero Trust.

# Roadmap

## Done

- [x] **Green CI end to end.** Fixed a Semgrep false positive, a deleted upstream action tag and a
      base-image CVE; the full pipeline (including the Docker build and the Compose smoke test) passes.
- [x] **Encrypt PII at rest.** AES-256-GCM envelope encryption with row binding, an HMAC blind
      index for lookups, master-key rotation, and a migration for existing data.
- [x] **Data export and deletion.** `GET /api/users/me/export`, `DELETE /api/users/me` (password
      re-check, immediate revocation of every token), `DELETE /api/users/me/sessions`.
- [x] **Tamper-evident audit log.** HMAC chain plus `python -m app.audit_verify`.
- [x] **Supply-chain hardening.** Actions and images pinned to SHA/digest, SPDX SBOM, keyless cosign
      signature and SBOM attestation, weekly re-scan. Dependabot was tried and removed: it opened
      major-version PRs at once, and bot PRs would add a bot to the contributor list.
- [x] **Threat model.** [THREAT_MODEL.md](THREAT_MODEL.md) (STRIDE, mapped to tests).
- [x] **MFA.** TOTP with replay protection and one-time recovery codes.
- [x] **Per-account back-off.** Progressive delay after failed passwords, enumeration-safe.
- [x] **Load testing.** k6 in CI: latency of authenticated reads and credential-stuffing throttling.

## Next

- Let a valid TOTP code bypass the password back-off, so an attacker can't slow down a user who
  has MFA.
- Email verification for new accounts.
- Store the master key in AWS KMS (a `KmsKeyProvider` behind the same wrap/unwrap interface).
- Fuzz the API from its OpenAPI schema with Schemathesis.
- Service-to-service mTLS and a policy engine (OPA or Cedar) toward Zero Trust.

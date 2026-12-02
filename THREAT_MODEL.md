# AegisID threat model

STRIDE analysis of the AegisID API: what is being protected, where the trust boundaries are, how
each threat is handled, and which test proves the control works. Last reviewed: 2026-12-01.

## What we protect

| Asset | Why it matters |
| --- | --- |
| Credentials: password hashes, TOTP secrets, recovery codes, refresh tokens | Account takeover |
| JWT signing key | Anyone holding it can mint tokens for any user or role |
| Personal data: email addresses | Privacy; the data a breach would expose |
| Roles (`IAM_ADMIN`) | Control over every other account |
| Audit log | Evidence of who did what; attackers want to erase it |
| Availability of login | Lockout of every user if login goes down |

## Trust boundaries

```
 Internet ──► [B1] API (FastAPI, :8080) ──► [B2] PostgreSQL   (users, refresh-token hashes, recovery-code hashes)
                       │                  ──► [B2] Redis        (rate-limit buckets, denylist, back-off counters)
                       │                  ──► [B3] Key material (JWT key, PII master key, blind-index key, audit key)
                       ├──► [B4] Metrics :9100 (internal network only) ──► Prometheus / Grafana
                       └──► [B5] Audit log ──► log shipper ──► append-only storage
 Other services ──► JWKS (public key only) ──► verify tokens locally
 CI/CD [B6]: GitHub Actions ──► GHCR (signed image) ──► deploy
```

* **B1:** everything from the client is untrusted, including headers such as `X-Forwarded-For`.
* **B2:** the database and Redis are trusted to store data, but a database leak is in scope.
* **B3:** keys are injected at runtime from env/secret files (Secrets Manager or KMS in production),
  never baked into the image or stored in the database.
* **B6:** third-party code (actions, base images, packages) is untrusted until pinned and scanned.

## STRIDE

### Spoofing (pretending to be someone else)

| Threat | Control | Proof |
| --- | --- | --- |
| Forged JWT with `alg: none` | Algorithm pinned to RS256 | `test_unsigned_alg_none_token_is_rejected` |
| RS256→HS256 key confusion (sign with the public key) | Algorithm pinned, no HMAC algorithms accepted | `test_hs256_key_confusion_is_rejected` |
| Token signed by another key | Signature checked against our key only | `test_token_signed_by_another_key_is_rejected` |
| Token for another service, or expired | `aud`, `iss`, `exp`, `nbf` and required claims enforced | `test_expired_token_is_rejected`, `test_token_for_another_audience_is_rejected` |
| Stolen refresh token | One-time use; replay revokes the whole session family | `test_reusing_a_refresh_token_revokes_the_whole_family` |
| Password guessing / credential stuffing | Per-IP limit on `/api/auth/**` (fails closed), per-account progressive back-off (also for unknown emails), Argon2id | `test_credential_stuffing_is_throttled`, `test_backoff_*`, k6 `login_stuffing` |
| Stolen password | TOTP MFA; codes cannot be replayed; enabling MFA signs out every session | `test_password_alone_is_not_enough_once_mfa_is_on`, `test_a_code_cannot_be_replayed` |
| Stolen access token used to change security settings | Delete account, MFA setup and MFA disable need the password again, with the same back-off as login | `test_reauth_shares_the_backoff`, `test_setup_requires_the_password` |
| Spoofed client IP to dodge per-IP limits | Uvicorn `--no-proxy-headers`: limits key on the real TCP peer | Config; README "Behind a load balancer" |

### Tampering

| Threat | Control | Proof |
| --- | --- | --- |
| Mass assignment (`{"role": "IAM_ADMIN"}` in a profile update) | Pydantic models with `extra="forbid"` | `test_register_rejects_unknown_fields_mass_assignment`, `test_profile_update_cannot_change_role` |
| SQL injection | SQLAlchemy parameterized queries only; Semgrep OWASP rules in CI | Semgrep gate |
| Swapping encrypted PII between rows (DB write access) | AES-GCM associated data binds each ciphertext to its row and column | `test_ciphertext_is_bound_to_its_row` |
| Editing or deleting audit entries | HMAC chain per process with a key outside the log pipeline; `python -m app.audit_verify` | `test_edited_entry_is_detected`, `test_deleted_entry_is_detected` |
| Malicious or hijacked dependency / action / base image | Actions and images pinned to SHA/digest, pip-audit, Trivy, weekly re-scan | CI `semgrep`, `test`, `image` jobs |
| Tampered release image | Keyless cosign signature + signed SBOM attestation, verified by digest | CI `publish` job |

### Repudiation

| Threat | Control |
| --- | --- |
| "I never changed that role / deleted that account" | Every login, 401, 403, 429, role change, MFA change, export and deletion is audited with the acting user id, outcome, path and IP |
| Attacker erases their tracks | Tamper-evident chain + shipping to append-only storage. **Gap:** cutting the newest entries is not detectable from the chain alone; real-time shipping is what closes it (`test_tail_truncation_is_a_known_limit` documents it) |

### Information disclosure

| Threat | Control | Proof |
| --- | --- | --- |
| Account enumeration through register | Always 202 | `test_register_does_not_reveal_existing_accounts` |
| Account enumeration through login timing | Dummy Argon2 verify for unknown emails | `test_wrong_password_and_unknown_email_look_identical` |
| Account enumeration through the back-off | Back-off keyed by the submitted email's blind index, existing or not | `test_unknown_emails_are_throttled_the_same_way` |
| BOLA / IDOR: reading another user's object | Object-level check before any lookup; strangers get 403 even for ids that do not exist | `test_user_cannot_read_another_users_profile`, `test_nonexistent_id_gives_403_not_404_to_strangers`; custom Semgrep rule |
| Database leak exposes emails | Envelope encryption (AES-256-GCM, per-value data key) + HMAC blind index; keys outside the DB | `test_database_never_holds_the_plaintext_email` |
| Database leak exposes credentials | Argon2id password hashes; SHA-256 hashes of refresh tokens and recovery codes; TOTP secret encrypted | `test_totp_secret_is_encrypted_and_not_exported` |
| PII in tokens or logs | JWT carries only user id, roles, jti; audit log has ids only; Semgrep rule blocks logging tokens/passwords | `test_token_contains_no_pii`, `test_api_events_are_chained_and_contain_no_pii` |
| Error messages echo input | Validation errors list field names only | `test_errors_do_not_echo_input` |
| Attack-surface map from API docs | `/docs` and `/openapi.json` disabled by default | Config |
| Metrics leak | Metrics on a separate port, never published | `docker-compose.yml` |

**Accepted:** after a correct password, login answers `mfa_required`, which confirms the password.
This is how most providers do it; the second factor and the back-off on wrong codes protect the
account. A one-step form that hides it would need a challenge token flow.

### Denial of service

| Threat | Control |
| --- | --- |
| Request floods | Redis token bucket per IP (before any RSA work) and per user, shared across instances |
| Expensive Argon2 calls as an amplifier | Auth endpoints limited to ~10/min per IP before hashing |
| Redis outage | Auth endpoints fail closed (503); other endpoints fail open, with a metric and alert |
| Locking a victim out with the back-off | Accepted risk, bounded: a delay capped at 15 min, never a permanent lock; it only slows password attempts. Next step: let a valid TOTP code skip the delay |
| Metric cardinality explosion | Metrics labelled by route template, not raw path |

### Elevation of privilege

| Threat | Control | Proof |
| --- | --- | --- |
| Regular user calls admin API | `require_admin` on the router and on every route (defence in depth) | `test_regular_user_cannot_use_admin_api` |
| Forgotten auth check on a new `{id}` route | Custom Semgrep rule fails CI | `.semgrep/aegisid-rules.yml` |
| Admin locks out the last admin | Admins cannot change their own role or delete their own account | `test_admin_cannot_delete_own_account`, `test_bootstrap_admin_can_change_roles` (409 on own role) |
| Deleted or demoted user keeps using old tokens | Per-user revocation cutoff in Redis; short 15-minute tokens | `test_deleted_account_is_gone_and_every_token_dies` |
| Container breakout impact | Non-root user, read-only filesystem, `no-new-privileges`, no pip in the runtime image | `Dockerfile`, `docker-compose.yml` |

## Residual risks and next steps

1. **Denylist fails open.** If Redis is down, revoked access tokens work until they expire (at most
   15 minutes). Alerted via `aegis_denylist_errors_total`.
2. **Keys are environment variables.** In production: AWS KMS for the PII master key (the vault's
   wrap/unwrap calls map to `GenerateDataKey`/`Decrypt`), Secrets Manager for the rest, and rotation
   runbooks. `PiiVault.rewrap` already supports master-key rotation.
3. **No service-to-service authentication.** Next: mTLS between services and a policy engine
   (OPA or Cedar) toward Zero Trust.
4. **No email verification** for new accounts.
5. **The blind index allows offline guessing** if both the database and the index key leak.
   Low-entropy values like emails cannot be fully protected by any deterministic index.

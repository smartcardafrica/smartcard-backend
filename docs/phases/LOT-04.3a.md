# LOT-04.3a — Staff Accounts, TOTP and Recovery Codes

## Objective

Give the platform its first administrators: staff accounts created by
an operator, enrolled with a password and a TOTP authenticator, signing
in through a separate administration zone with a mandatory second
factor.

## Scope

- Migration `0005_create_iam_staff_mfa.sql`:
  - `iam.users.account_type` (`CUSTOMER` / `STAFF`), not updatable by
    the API role;
  - challenge purposes `STAFF_ENROLLMENT` and `MFA_LOGIN`;
  - `iam.sessions.auth_time` updatable (reauthentication), constraint
    `created_at <= auth_time <= last_seen_at`;
  - `iam.mfa_credentials` (TOTP secret encrypted with a dedicated
    keyring, last accepted step, one active and one pending factor per
    kind);
  - `iam.mfa_recovery_codes` (HMAC digests, single use);
  - `INSERT` on `iam.user_roles` for the bootstrap CLI.
- Domain: `AccountType`, `MfaCredentialId`, `RecoveryCodeId`, challenge
  purposes, `RevocationReason::AdminRevoked`.
- Infrastructure: `totp` (RFC 6238 through `totp-rs` 6), `recovery_codes`,
  keyring associated-data contexts, staff use cases (`create_staff`,
  `reissue_staff_enrollment`, `start_staff_enrollment`,
  `confirm_staff_enrollment`, `staff_login`, `verify_staff_mfa`,
  `reauthenticate_staff`, `rotate_recovery_codes`, `staff_profile`),
  sessions per audience.
- API: administration zone (origin `ADMIN_WEB_PUBLIC_BASE_URL`, cookies
  `__Host-sc_admin_session` / `__Host-sc_admin_presession`, CSRF binding
  kinds `staff-session` / `staff-pre-session`), extractor `CurrentStaff`.
- Endpoints: `GET /admin/auth/csrf`, `POST /admin/auth/login`,
  `/admin/auth/mfa/verify`, `/admin/auth/logout`,
  `/admin/auth/enrollment/start`, `/admin/auth/enrollment/confirm`,
  `/admin/auth/reauthenticate`, `GET /admin/me`,
  `POST /admin/me/mfa/recovery-codes/rotate`.
- CLI `smartcard-admin`: `create-staff`, `reissue-enrollment`.

## Decisions (validated on 3 December 2026)

1. LOT-04.3 is split: 04.3a (this lot) and 04.3b (AuthorizationService,
   role management endpoints).
2. Separate administration origin: the `/admin` routes accept only
   `ADMIN_WEB_PUBLIC_BASE_URL`, which must differ from the customer origin.
3. Separate accounts: staff accounts never sign in on the customer side
   and are invisible to registration, verification resend and password
   reset (same generic responses). An address used by a customer cannot
   become a staff account.
4. "Explicitly endowed" permissions (`cards.activation.rotate`,
   `cards.replace`, catalog writes for PLATFORM_ADMIN) are deferred to
   the lots that use them (LOT-07, LOT-09).

## Technical choices

- TOTP: SHA-1, 6 digits, 30 s, ±1 step, 160-bit secrets. The matched
  step is persisted atomically (`last_used_step < step`): a code is never
  accepted twice. TOTP is not phishing-resistant; WebAuthn is reserved
  in the schema.
- Secrets encrypted with `CRYPTO_MFA_KEYS` (API only), bound to the
  credential identifier and to the `smartcard/mfa-secret/v1` context.
- Enrollment: the link stays valid until confirmation; starting again
  replaces the pending secret. Confirmation checks the password policy
  before the code (a rejected password does not consume a step), sets
  the password, activates the factor, verifies the account and returns
  10 recovery codes, in one transaction. No session is opened.
- Sign-in: password step with the customer limits (separate counters),
  then a 5-minute single-use challenge. Second factor: TOTP or recovery
  code, 5 failures per 5 minutes per account. Staff sessions: 15 min
  idle, 8 h absolute, `AuthLevel::Mfa`.
- Reauthentication: a fresh TOTP moves `auth_time` forward; sensitive
  actions require it within 5 minutes (`REAUTH_REQUIRED` otherwise).
- Staff password recovery goes through the CLI (`reissue-enrollment`),
  never through a public email link.

## Deferred

- AuthorizationService, `/admin/roles`, `/admin/users/{id}/roles`,
  last SECURITY_ADMIN protection: LOT-04.3b.
- Purge, metrics, MFA keyring re-encryption: LOT-04.4.
- Customer MFA (P1), WebAuthn.

## Validation

    cargo fmt --all -- --check
    cargo check --workspace --all-targets --all-features --locked
    cargo test --workspace --all-targets --all-features --locked
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
    ./scripts/test-database.sh

`scripts/test-database.sh` now runs `database_foundation`,
`iam_accounts`, `iam_sessions` and `iam_staff`.

## Status

Validated: 266 tests, Clippy, `test-database.sh` (four PostgreSQL
suites) and manual CLI and curl flow (commit `1988e03`).

Follow-up fix `fix(iam): encrypt TOTP secrets with the dedicated MFA
keyring`: `AppContext` passed the envelope keyring as MFA keyring;
`IamAccounts::new` now refuses it at startup. Staff enrolled before the
fix must be re-enrolled (`smartcard-admin reissue-enrollment`).

# ADR — Separate Staff Accounts, Administration Zone and TOTP

## Status

Accepted (LOT-04.3a).

## Context

Administrators can change prices, roles, card states and platform
availability. The security architecture requires MFA for every staff
access, no public staff registration, no default password, and no
mixing of customer and staff sessions.

## Decisions

1. Staff and customer accounts are separate identities
   (`iam.users.account_type`, fixed at creation). Customer flows ignore
   staff accounts with their usual generic answers.
2. Staff accounts are created by the `smartcard-admin` CLI, which prints
   a single-use enrollment link (24 h). The staff member chooses the
   password and registers a TOTP authenticator through that link.
3. The administration application has its own origin, cookies and CSRF
   binding kinds. A page, token or cookie of one zone is never accepted
   by the other.
4. Staff sign-in is two-step: password (no session), then TOTP or a
   recovery code within 5 minutes. Every staff session is `MFA`, 15 min
   idle, 8 h absolute.
5. TOTP RFC 6238 (SHA-1, 6 digits, 30 s, ±1 step) with persisted last
   step. Secrets encrypted with a dedicated API-only keyring.
6. 10 recovery codes of 128 bits, stored as HMAC digests, single use,
   all revoked at rotation.
7. Sensitive staff actions require a second factor proven within the
   last 5 minutes (`POST /admin/auth/reauthenticate`).

## Consequences

- An employee who is also a customer uses two addresses.
- Lost device or password: an operator runs `reissue-enrollment`, which
  revokes the factor, recovery codes, sessions and password.
- TOTP remains phishable; WebAuthn (reserved in `mfa_credentials.kind`)
  should become mandatory for SECURITY_ADMIN when the definitive
  administration domain is known.
- MFA keys cannot be dropped while factors use them; re-encryption
  tooling is needed before the first rotation (LOT-04.4).
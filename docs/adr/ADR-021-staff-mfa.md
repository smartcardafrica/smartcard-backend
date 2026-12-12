# ADR-021 — Mandatory MFA for Staff

## Status

Accepted (LOT-04.3a, LOT-04.3b, LOT-04.4). Summary of
`ADR-LOT04.3-staff-accounts-and-totp.md` and
`ADR-LOT04.4-retention-and-key-rotation.md`.

## Decision

- Staff accounts are separate from customer accounts, created by the
  `smartcard-admin` CLI with a single-use enrollment link; no default
  password.
- Initial method: TOTP (RFC 6238, SHA-1, 6 digits, 30 s, ±1 step),
  last accepted step persisted (no replay). WebAuthn is reserved in the
  schema and should become mandatory for `SECURITY_ADMIN` once the
  administration domain is final.
- Two-step sign-in: password (no session), then TOTP or a single-use
  recovery code (10 codes of 128 bits, HMAC digests). Only `MFA`
  sessions hold staff permissions.
- Sensitive actions (recovery code rotation, roles, staff sessions)
  require a second factor proven within the last 5 minutes.
- Recovery: recovery codes, or `reissue-enrollment` by an operator
  (revokes factor, codes, sessions and password).
- TOTP secrets are encrypted with a dedicated keyring
  (`CRYPTO_MFA_KEYS`, API only); the API refuses to start if it shares
  a key with the envelope keyring. Keys rotate through
  `smartcard-admin reencrypt-mfa-secrets` (schema owner role).

## Consequences

TOTP stays phishable. A lost device without recovery codes requires an
operator. MFA keys can only be removed after re-encryption.
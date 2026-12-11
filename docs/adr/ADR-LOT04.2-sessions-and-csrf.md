# ADR — Opaque Sessions and Signed Double-Submit CSRF

## Status

Validated: 233 tests, Clippy, `test-database.sh` (three PostgreSQL
suites) and manual curl flow (commit `89a7916`).

## Context

The SmartCard web zones (Store, My, Business, Admin) are served from
the same site as the API behind Traefik. Sessions must be revocable
immediately (lost device, password change, suspended account), must
not expose secrets to JavaScript, and browser mutations must resist
cross-site request forgery, including during login and registration.

## Decisions

1. Opaque server-side sessions instead of JWT. The cookie holds a
   256-bit random token; PostgreSQL holds its SHA-256 digest. Every
   request checks revocation, expiry and the account status.
2. Cookie `__Host-sc_session`: `Secure`, `HttpOnly`, `Path=/`, no
   `Domain`, `SameSite=Lax`. Idle expiry 24 h (sliding, written at most
   every 5 minutes), absolute expiry 7 days, both enforced in SQL.
3. CSRF token = base64url(nonce ‖ HMAC-SHA-256(key, version, binding
   kind, cookie digest, nonce)), sent in `X-CSRF-Token`. It is bound to
   the session cookie, or before login to the `__Host-sc_presession`
   cookie (2 h). No server state, constant-time verification, dedicated
   key `CRYPTO_CSRF_KEY`.
4. Every unsafe method of the `auth` and `me` routers also requires an
   `Origin` exactly equal to the origin of `WEB_PUBLIC_BASE_URL`;
   requests without `Origin` are rejected.
5. Login rotates any presented session and returns a CSRF token bound
   to the new session. Password change, password reset and revoke-all
   revoke every session of the account.
6. Rate limits count failures only, per (email, client address) and per
   email; never per address alone. The client address comes from the
   TCP peer, or from `X-Forwarded-For` only when the peer belongs to
   `HTTP_TRUSTED_PROXIES` (rightmost untrusted hop).
7. Sensitive account operations require the current password until
   MFA step-up exists.

## Consequences

- Revocation is immediate; each authenticated request costs one
  indexed read and, at most every 5 minutes, one write.
- Clients must fetch `GET /auth/csrf` before their first mutation and
  after a password change.
- Rotating `CRYPTO_CSRF_KEY` invalidates tokens of open pages; they
  recover by fetching a new token.
- New cookie-authenticated routers must be merged into the CSRF-
  protected browser router.
- Non-browser clients (SmartCard Studio) will need a separate audience
  and authentication scheme (LOT-04.3 or later).
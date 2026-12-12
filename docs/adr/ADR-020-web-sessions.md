# ADR-020 — Opaque Web Sessions per Zone

## Status

Accepted (LOT-04.2 and LOT-04.3a). Summary of
`ADR-LOT04.2-sessions-and-csrf.md` and
`ADR-LOT04.3-staff-accounts-and-totp.md`, which keep the details.

## Decision

- Server-side opaque sessions: a 256-bit random token in the cookie,
  its SHA-256 digest in `iam.sessions`. No JWT, no token in
  `localStorage`.
- One host-only cookie per zone: `__Host-sc_session` (customer web) and
  `__Host-sc_admin_session` (administration), `Secure`, `HttpOnly`,
  `Path=/`, no `Domain`. A session of one zone is never accepted by the
  other (`audience` column).
- Expiry enforced in SQL: customer 24 h idle / 7 days absolute, staff
  15 min idle / 8 h absolute. Every request checks revocation, expiry
  and the account status.
- CSRF: signed double-submit token bound to the session or pre-session
  cookie of the zone, plus an exact `Origin` check.
- Login rotates any presented session; password change, reset,
  revoke-all and administrator revocation revoke every session.
- Ended sessions are deleted 30 days after their end (LOT-04.4).
- No SSO at P0.

## Consequences

Revocation is immediate at the cost of one indexed read per request.
Mobile clients (SmartCard Studio) will need their own audience and
token scheme (ADR-026, later).
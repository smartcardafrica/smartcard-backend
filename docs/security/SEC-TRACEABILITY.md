# Security tests SEC-01 to SEC-06 — traceability

Source: `03-SECURITY-ARCHITECTURE.md`, section 19 (phase 1, IAM).
Automated tests only; browser tests (Playwright) are listed as pending.

Test locations:

- `unit`: `#[test]` modules of the crates (`cargo test`);
- `http`: router tests without PostgreSQL (`crates/api/tests/*.rs`);
- `pg`: PostgreSQL suites run by `scripts/test-database.sh`
  (`iam_accounts`, `iam_sessions`, `iam_staff`, `iam_roles`,
  `iam_hardening`), scenario functions `assert_*`.

Status: `PASS` = passing in the authoring environment and, up to
LOT-04.3b, with Docker on the maintainer workstation. `NOT_RUN` =
planned, not automated yet.

## SEC-01 — Registration, verification, reset, expired/consumed challenges, anti-enumeration

| Requirement | Tests | Status |
|---|---|---|
| Registration atomic, payload encrypted | pg `iam_accounts::assert_registration_is_atomic_and_encrypted` | PASS |
| Verification single use, concurrent use | pg `iam_accounts::assert_verification_is_single_use`, `assert_concurrent_verification` | PASS |
| Expired challenge refused | pg `iam_accounts::assert_expired_tokens_are_rejected` | PASS |
| Pending registration replaced | pg `iam_accounts::assert_latest_pending_registration_wins` | PASS |
| Existing account: generic answer, owner notified | pg `iam_accounts::assert_existing_account_is_notified_not_changed`, `assert_http_contract` | PASS |
| Resend rules and limits | pg `iam_accounts::assert_resend_rules` | PASS |
| Reset: generic request, single use, 30 min, sessions revoked | pg `iam_sessions::assert_password_reset`, `assert_reset_requests_are_limited` | PASS |
| Malformed tokens get a generic error | http `auth::verify_rejects_malformed_tokens_with_a_generic_error`, `password_reset_confirm_rejects_malformed_tokens` | PASS |
| Staff addresses invisible to customer flows | pg `iam_staff::assert_customer_flows_ignore_staff` | PASS |
| Expired challenges deleted after 30 days | pg `iam_hardening::assert_purge_keeps_live_data` | PASS |

## SEC-02 — Argon2id, rehash, bounded saturation, rate limits

| Requirement | Tests | Status |
|---|---|---|
| Argon2id, unique salt, OWASP minimum | unit `password::hashes_with_argon2id_and_verifies`, `uses_a_unique_salt_per_hash`, `rejects_parameters_below_owasp_minimum`; unit `config::iam::rejects_weak_argon2_parameters` | PASS |
| Rehash of outdated hashes at login | unit `password::detects_outdated_parameters`; pg `iam_sessions::assert_outdated_hashes_are_upgraded` | PASS |
| Unknown accounts cost the same | unit `password::missing_hashes_never_verify` | PASS |
| Bounded saturation (semaphore + deadline) | unit `password::saturation_is_bounded_by_the_deadline` (LOT-04.4); unit `config::settings::rejects_password_hashing_slower_than_requests` | PASS |
| Login failures limited per account and per (account, address) | pg `iam_sessions::assert_failed_logins_are_limited` | PASS |
| Second factor failures limited | pg `iam_staff::assert_mfa_failures_are_limited` | PASS |
| Proxy addresses trusted only from `HTTP_TRUSTED_PROXIES` | unit `config::proxy::*` | PASS |

Deliberate difference: no limit per client address alone (carrier NAT),
see ADR-025.

## SEC-03 — Session fixation, idle/absolute expiry, real logout, rotation, suspension

| Requirement | Tests | Status |
|---|---|---|
| Opaque session, host-only `HttpOnly` cookie | pg `iam_sessions::assert_login_creates_a_session`; unit `cookies::session_cookies_are_host_only_and_http_only` | PASS |
| Fixation: login rotates the presented session | pg `iam_sessions::assert_login_rotates_the_presented_session` | PASS |
| Idle and absolute expiry, revoked, unknown, suspended account | pg `iam_sessions::assert_invalid_sessions_are_rejected` | PASS |
| Real logout, session list, revoke one / all | pg `iam_sessions::assert_session_management`, `assert_revoke_all_requires_the_password`; http `auth::logout_without_session_clears_the_cookie` | PASS |
| Password change revokes other sessions | pg `iam_sessions::assert_password_change` | PASS |
| Malformed cookies expired and cleared | http `auth::malformed_session_cookies_are_expired_and_cleared`, `admin_auth::malformed_staff_cookies_clear_the_staff_cookie` | PASS |
| Staff session window (15 min / 8 h, MFA level) | pg `iam_staff::assert_staff_sign_in` | PASS |
| Administrator revokes staff sessions | pg `iam_roles::assert_staff_session_revocation` | PASS |
| Suspended staff: open session and permissions stop | pg `iam_hardening::assert_suspended_staff_lose_access` (LOT-04.4) | PASS |
| Ended sessions deleted after 30 days | pg `iam_hardening::assert_purge_keeps_live_data` | PASS |

## SEC-04 — CSRF including login, sub-domain Origin, host-only cookie

| Requirement | Tests | Status |
|---|---|---|
| Unsafe requests need a token bound to the cookie (login included) | http `auth::unsafe_requests_without_csrf_token_are_rejected`, `csrf_tokens_are_bound_to_their_cookie`, `safe_methods_skip_csrf_checks` | PASS |
| Exact `Origin`: other origin, scheme, port, sub-domain, suffix | unit `middlewares::csrf::origin_must_match_exactly` (sub-domain case added in LOT-04.4); http `auth::unsafe_requests_from_other_origins_are_rejected` | PASS |
| Host-only pre-session cookie | http `auth::csrf_endpoint_sets_a_host_only_pre_session_cookie`, `admin_auth::admin_csrf_uses_a_dedicated_pre_session_cookie` | PASS |
| Zones never share cookies, tokens or origins | unit `middlewares::csrf::zones_never_share_cookies_or_bindings`; http `admin_auth::customer_pages_are_rejected_by_admin_routes`, `admin_pages_are_rejected_by_customer_routes`, `admin_roles::role_commands_belong_to_the_admin_zone` | PASS |
| Real browser behaviour (SameSite, `__Host-` prefix) | Playwright, once the frontend exists | NOT_RUN |

## SEC-05 — Mandatory staff MFA, pre-MFA challenge without rights, TOTP replay, recovery

| Requirement | Tests | Status |
|---|---|---|
| Enrollment: no default password, single-use link, no session | pg `iam_staff::assert_staff_creation`, `assert_enrollment`; http `admin_auth::enrollment_rejects_malformed_links` | PASS |
| No session before the second factor; challenge single use | pg `iam_staff::assert_staff_sign_in`; http `admin_auth::admin_me_requires_a_staff_session`, `mfa_verification_requires_exactly_one_proof` | PASS |
| TOTP RFC 6238, window, replay refused | unit `totp::matches_rfc_6238_vectors`, `rejects_codes_outside_the_window`, `returns_the_matched_step`; pg `iam_staff::assert_staff_sign_in` | PASS |
| Recovery codes single use, rotation revokes old codes | unit `recovery_codes::*`; pg `iam_staff::assert_staff_sign_in`, `assert_reauthentication` | PASS |
| Lost device: operator re-enrollment | pg `iam_staff::assert_reissued_enrollment` | PASS |
| Only MFA staff sessions hold permissions | `has_permission` (audience and level); pg `iam_roles::assert_role_assignment` | PASS |
| Dedicated MFA keyring, rotation without lockout | unit `iam::accounts::requires_the_dedicated_mfa_keyring`, `context::database_context_builds_the_iam_service_with_its_own_keys`; pg `iam_hardening::assert_mfa_secrets_are_reencrypted` | PASS |

## SEC-06 — Role escalation, self-grant, last administrator, expired reauthentication

| Requirement | Tests | Status |
|---|---|---|
| Permission required, refusal audited | pg `iam_roles::assert_catalog_and_staff_list`, `assert_role_assignment`, `assert_staff_session_revocation` | PASS |
| No self-grant, no self-removal (audited) | pg `iam_roles::assert_role_assignment`, `assert_role_revocation` | PASS |
| Role change applies to open sessions | pg `iam_roles::assert_role_assignment`, `assert_role_revocation` | PASS |
| Last active `SECURITY_ADMIN`, concurrent removals (TST-C13) | pg `iam_roles::assert_last_security_admin_is_protected` (3 rounds; fails without the advisory lock) | PASS |
| Expired reauthentication proof | pg `iam_roles::assert_role_assignment`, `iam_staff::assert_reauthentication` | PASS |
| Idempotent replay, key reuse conflict (TST-C11) | pg `iam_roles::assert_role_assignment`, `assert_staff_session_revocation` | PASS |
| Least privilege of database roles | pg `*::assert_least_privilege`, `iam_hardening::assert_worker_privileges` | PASS |
| Suspended administrator loses permissions | pg `iam_hardening::assert_suspended_staff_lose_access` | PASS |

## Related checks outside SEC-01 to SEC-06

- SEC-19 (secrets in logs, traces, outbox): manual log inspection at
  every lot recipe; http `telemetry::correlates_response_id_and_omits_sensitive_request_data`.
  Systematic automated inspection remains to be built.
- SEC-20 (key rotation): MFA keys covered above; envelope key rotation
  covered by unit `crypto::rotated_keyring_still_opens_previous_envelopes`.
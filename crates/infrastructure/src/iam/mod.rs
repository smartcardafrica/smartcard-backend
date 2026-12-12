//! IAM persistence and use cases.

pub mod accounts;
pub mod authorization;
pub mod envelopes;
pub mod mfa_keys;
pub mod password_reset;
pub mod rate_limit;
pub mod recovery_codes;
pub mod roles;
pub mod sessions;
pub mod staff;
pub mod totp;

pub use accounts::{AccountError, AccountSettings, IamAccounts, RegisterUser};
pub use rate_limit::{RateLimitDecision, RateLimitPolicy};
pub use roles::{
    Idempotent, MAX_STAFF_PAGE, RoleAssignment, RoleChange, RoleDefinition, StaffMember, StaffPage,
    StaffRoles, StaffSessionsRevoked,
};
pub use sessions::{
    AccountProfile, ActorContext, RequestMeta, SESSION_TOUCH_INTERVAL, SessionSummary, SignedIn,
};
pub use staff::{
    MfaChallenge, MfaProof, NewStaff, StaffEnrollmentLink, StaffProfile, TotpEnrollment,
};

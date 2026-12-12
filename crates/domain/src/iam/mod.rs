//! Identity and access management domain rules.
//!
//! This module is free of I/O: it only validates and normalizes values.
pub mod authorization;
pub mod challenge;
pub mod display_name;
pub mod email;
pub mod password;
pub mod session;
pub mod user;

pub use authorization::{Permission, SECURITY_ADMIN_ROLE};
pub use challenge::ChallengePurpose;
pub use display_name::{DisplayName, DisplayNameError};
pub use email::{EmailAddress, EmailAddressError};
pub use password::{Password, PasswordPolicyError};
pub use session::{AuthLevel, RevocationReason, SessionAudience};
pub use user::{AccountType, UserStatus};

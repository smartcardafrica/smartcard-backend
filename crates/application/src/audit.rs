use serde_json::Value;
use smartcard_domain::identifiers::EventId;
use uuid::Uuid;

/// Identifies the origin of an audited action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActorKind {
    User,
    Staff,
    System,
    Service,
}

impl ActorKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "USER",
            Self::Staff => "STAFF",
            Self::System => "SYSTEM",
            Self::Service => "SERVICE",
        }
    }
}

/// Describes the outcome of an audited operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditOutcome {
    Success,
    Denied,
    Failure,
}

impl AuditOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "SUCCESS",
            Self::Denied => "DENIED",
            Self::Failure => "FAILURE",
        }
    }
}

/// Represents an audit event containing public-safe metadata.
#[derive(Debug, Clone)]
pub struct AuditEvent {
    pub id: EventId,
    pub actor_id: Option<Uuid>,
    pub actor_kind: ActorKind,
    pub action: String,
    pub resource_type: String,
    pub resource_id: Option<Uuid>,
    pub outcome: AuditOutcome,
    pub reason: Option<String>,
    pub request_id: String,
    pub changes_redacted: Option<Value>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actor_kinds_use_stable_database_values() {
        assert_eq!(ActorKind::User.as_str(), "USER");
        assert_eq!(ActorKind::Staff.as_str(), "STAFF");
        assert_eq!(ActorKind::System.as_str(), "SYSTEM");
        assert_eq!(ActorKind::Service.as_str(), "SERVICE");
    }

    #[test]
    fn outcomes_use_stable_database_values() {
        assert_eq!(AuditOutcome::Success.as_str(), "SUCCESS");
        assert_eq!(AuditOutcome::Denied.as_str(), "DENIED");
        assert_eq!(AuditOutcome::Failure.as_str(), "FAILURE");
    }
}

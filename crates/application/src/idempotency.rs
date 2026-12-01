use serde_json::Value;

/// Result of checking an idempotency record.
#[derive(Debug, Clone, PartialEq)]
pub enum IdempotencyDecision {
    /// The current transaction owns the new record.
    New,

    /// A previously committed response can be returned.
    Replay { status: i16, body: Value },

    /// The same key was used for another request.
    Conflict,

    /// The key is outside its supported replay window.
    Expired,

    /// An incomplete record already exists.
    InProgress,
}

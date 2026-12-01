use serde_json::Value;
use smartcard_domain::identifiers::EventId;

/// An event that must be persisted with a business transaction.
#[derive(Debug, Clone)]
pub struct OutboxEvent {
    pub id: EventId,
    pub event_type: String,
    pub payload: Value,
    pub dedupe_key: Option<String>,
}

impl OutboxEvent {
    pub fn new(event_type: impl Into<String>, payload: Value) -> Self {
        Self {
            id: EventId::generate(),
            event_type: event_type.into(),
            payload,
            dedupe_key: None,
        }
    }

    pub fn with_dedupe_key(mut self, key: impl Into<String>) -> Self {
        self.dedupe_key = Some(key.into());
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn creates_event_with_unique_identifier() {
        let first = OutboxEvent::new("profile.published.v1", json!({}));
        let second = OutboxEvent::new("profile.published.v1", json!({}));

        assert_ne!(first.id, second.id);
    }

    #[test]
    fn preserves_deduplication_key() {
        let event = OutboxEvent::new("profile.published.v1", json!({"revision": 1}))
            .with_dedupe_key("profile:123:revision:1");

        assert_eq!(event.dedupe_key.as_deref(), Some("profile:123:revision:1"));
    }
}

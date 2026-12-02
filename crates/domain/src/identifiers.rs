use std::fmt;

use uuid::Uuid;

/// Strongly typed identifier for a durable event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EventId(Uuid);

impl EventId {
    pub fn generate() -> Self {
        Self(Uuid::now_v7())
    }

    pub const fn from_uuid(value: Uuid) -> Self {
        Self(value)
    }

    pub const fn as_uuid(self) -> Uuid {
        self.0
    }
}

impl fmt::Display for EventId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_version_seven_identifiers() {
        let id = EventId::generate();

        assert_eq!(id.as_uuid().get_version_num(), 7);
    }

    #[test]
    fn generates_distinct_identifiers() {
        assert_ne!(EventId::generate(), EventId::generate());
    }

    #[test]
    fn preserves_existing_uuid() {
        let uuid = Uuid::now_v7();

        let id = EventId::from_uuid(uuid);

        assert_eq!(id.as_uuid(), uuid);
    }

    #[test]
    fn displays_underlying_uuid() {
        let uuid = Uuid::now_v7();

        assert_eq!(EventId::from_uuid(uuid).to_string(), uuid.to_string());
    }
}

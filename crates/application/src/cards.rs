//! Audit vocabulary of card batches and cards.

/// Resource type of batch audit events.
pub const AUDIT_RESOURCE_BATCH: &str = "inventory.batch";

/// A batch was created.
pub const AUDIT_BATCH_CREATED: &str = "inventory.batch.created";

/// Cards of a batch were issued (tokens and write passwords generated).
pub const AUDIT_CARDS_ISSUED: &str = "cards.issued";

/// The supplier file of a batch (with NFC write passwords) was exported.
pub const AUDIT_SUPPLIER_FILE_EXPORTED: &str = "cards.supplier_file.exported";

/// A batch was marked as ordered from its supplier.
pub const AUDIT_BATCH_ORDERED: &str = "inventory.batch.ordered";

/// A batch was cancelled and its cards revoked.
pub const AUDIT_BATCH_CANCELLED: &str = "inventory.batch.cancelled";

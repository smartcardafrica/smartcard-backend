//! Registry of outbox event handlers.

use smartcard_application::iam::EMAIL_REQUESTED_EVENT;
use smartcard_infrastructure::{crypto::EnvelopeKeyring, outbox::ClaimedEvent};
use sqlx::PgPool;

use crate::{
    email::{self, EmailSender},
    processor::HandlerOutcome,
};

/// Routes each claimed event to the handler of its type.
///
/// Adding an event type means adding one match arm: the compiler and the
/// tests then cover the new route. Unknown types are dead-lettered.
pub struct Dispatcher<S> {
    pool: PgPool,
    envelope_keyring: EnvelopeKeyring,
    email_sender: S,
}

impl<S: EmailSender> Dispatcher<S> {
    pub fn new(pool: PgPool, envelope_keyring: EnvelopeKeyring, email_sender: S) -> Self {
        Self {
            pool,
            envelope_keyring,
            email_sender,
        }
    }

    pub fn email_sender(&self) -> &S {
        &self.email_sender
    }

    /// Returns the event types this worker can process.
    pub fn supported_event_types() -> &'static [&'static str] {
        &[EMAIL_REQUESTED_EVENT]
    }

    pub async fn dispatch(&self, event: ClaimedEvent) -> HandlerOutcome {
        match event.event_type.as_str() {
            EMAIL_REQUESTED_EVENT => {
                email::deliver(
                    &self.pool,
                    &self.envelope_keyring,
                    &self.email_sender,
                    &event,
                )
                .await
            }

            _ => {
                tracing::error!(
                    event_id = %event.id,
                    "No handler is registered for this outbox event type"
                );

                HandlerOutcome::PermanentFailure
            }
        }
    }
}

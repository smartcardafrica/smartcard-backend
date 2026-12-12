//! Delivery of encrypted IAM email envelopes.

pub mod smtp;
pub mod templates;

use smartcard_application::iam::{EmailEnvelopeContent, parse_email_requested_payload};
use smartcard_domain::identifiers::EmailEnvelopeId;
use smartcard_infrastructure::{crypto::EnvelopeKeyring, iam::envelopes, outbox::ClaimedEvent};
use sqlx::PgPool;

use crate::processor::HandlerOutcome;

pub use smtp::{EmailSender, OutgoingEmail, SendError, SmtpSender};

/// Handles one `iam.email.requested.v1` event.
///
/// Delivery is at least once. To limit duplicates, the envelope is
/// deleted right after a successful send: a redelivered event whose
/// envelope no longer exists is acknowledged without sending again.
pub async fn deliver<S: EmailSender>(
    pool: &PgPool,
    keyring: &EnvelopeKeyring,
    sender: &S,
    event: &ClaimedEvent,
) -> HandlerOutcome {
    let Some(envelope_id) = parse_email_requested_payload(&event.payload) else {
        tracing::error!(
            event_id = %event.id,
            "Email request payload is invalid"
        );

        return HandlerOutcome::PermanentFailure;
    };

    let envelope = match envelopes::load(pool, envelope_id).await {
        Ok(Some(envelope)) => envelope,

        Ok(None) => {
            tracing::info!(
                event_id = %event.id,
                "Email envelope already delivered or purged"
            );

            return HandlerOutcome::Success;
        }

        Err(_) => {
            tracing::warn!(event_id = %event.id, "Email envelope could not be loaded");

            return HandlerOutcome::RetryableFailure;
        }
    };

    if envelope.expired {
        discard(pool, envelope.id, event).await;

        tracing::warn!(
            event_id = %event.id,
            "Email envelope expired before delivery"
        );

        return HandlerOutcome::PermanentFailure;
    }

    // Keys may be missing after a misconfigured rotation: keep the
    // envelope until it expires so a fixed configuration can still
    // deliver a manually retried event.
    let Ok(plaintext) = keyring.open(
        envelope.id.as_uuid(),
        &envelope.template,
        &envelope.key_id,
        &envelope.nonce,
        &envelope.ciphertext,
    ) else {
        tracing::error!(
            event_id = %event.id,
            key_id = %envelope.key_id,
            "Email envelope decryption failed"
        );

        return HandlerOutcome::PermanentFailure;
    };

    let content = match serde_json::from_slice::<EmailEnvelopeContent>(&plaintext) {
        Ok(content) if content.template.as_str() == envelope.template => content,

        _ => {
            discard(pool, envelope.id, event).await;

            tracing::error!(event_id = %event.id, "Email envelope content is invalid");

            return HandlerOutcome::PermanentFailure;
        }
    };

    let Ok(rendered) = templates::render(&content) else {
        discard(pool, envelope.id, event).await;

        tracing::error!(event_id = %event.id, "Email template rendering failed");

        return HandlerOutcome::PermanentFailure;
    };

    let email = OutgoingEmail {
        to: content.recipient,
        subject: rendered.subject,
        text_body: rendered.text_body,
    };

    match sender.send(email).await {
        Ok(()) => {
            discard(pool, envelope.id, event).await;

            tracing::info!(
                event_id = %event.id,
                template = content.template.as_str(),
                "Transactional email sent"
            );

            HandlerOutcome::Success
        }

        Err(SendError::Transient) => {
            tracing::warn!(
                event_id = %event.id,
                attempt = event.attempts,
                "Transactional email delivery failed temporarily"
            );

            HandlerOutcome::RetryableFailure
        }

        Err(SendError::Permanent) => {
            discard(pool, envelope.id, event).await;

            tracing::error!(
                event_id = %event.id,
                "Transactional email rejected permanently"
            );

            HandlerOutcome::PermanentFailure
        }
    }
}

/// Deletes an envelope. A failure is logged: expired envelopes are
/// deleted by the periodic purge.
async fn discard(pool: &PgPool, id: EmailEnvelopeId, event: &ClaimedEvent) {
    if envelopes::delete(pool, id).await.is_err() {
        tracing::warn!(event_id = %event.id, "Email envelope deletion failed");
    }
}

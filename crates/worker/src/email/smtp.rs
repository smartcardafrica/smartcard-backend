//! SMTP delivery through `lettre` (Tokio + rustls).

use std::future::Future;

use anyhow::{Context, Result};
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    message::{Mailbox, header::ContentType},
    transport::smtp::authentication::Credentials,
};

use crate::config::{SmtpConfig, SmtpSecurity};

/// A message ready to be delivered.
#[derive(Clone, PartialEq, Eq)]
pub struct OutgoingEmail {
    pub to: String,
    pub subject: String,
    pub text_body: String,
}

impl std::fmt::Debug for OutgoingEmail {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OutgoingEmail")
            .field("subject", &self.subject)
            .finish_non_exhaustive()
    }
}

/// Delivery failure classification driving outbox retries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendError {
    /// Network errors, timeouts and SMTP 4xx replies: retry later.
    Transient,

    /// SMTP 5xx replies and invalid messages: retrying cannot help.
    Permanent,
}

/// Port used by the email handler, implemented by SMTP and test fakes.
pub trait EmailSender: Send + Sync {
    fn send(&self, email: OutgoingEmail) -> impl Future<Output = Result<(), SendError>> + Send;
}

/// SMTP implementation of `EmailSender`.
#[derive(Clone)]
pub struct SmtpSender {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
}

impl SmtpSender {
    pub fn new(config: &SmtpConfig) -> Result<Self> {
        let builder = match config.security {
            SmtpSecurity::None => {
                AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(config.host.clone())
            }

            SmtpSecurity::StartTls => {
                AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&config.host)
                    .context("Invalid SMTP relay configuration")?
            }

            SmtpSecurity::Tls => AsyncSmtpTransport::<Tokio1Executor>::relay(&config.host)
                .context("Invalid SMTP relay configuration")?,
        };

        let mut builder = builder.port(config.port).timeout(Some(config.timeout));

        if let Some(credentials) = &config.credentials {
            builder = builder.credentials(Credentials::new(
                credentials.username.clone(),
                credentials.password.clone(),
            ));
        }

        let transport: AsyncSmtpTransport<Tokio1Executor> = builder.build();

        Ok(Self {
            transport,
            from: config.from.clone(),
        })
    }
}

impl EmailSender for SmtpSender {
    async fn send(&self, email: OutgoingEmail) -> Result<(), SendError> {
        let to: Mailbox = email.to.parse().map_err(|_| SendError::Permanent)?;

        let message = Message::builder()
            .from(self.from.clone())
            .to(to)
            .subject(email.subject)
            .header(ContentType::TEXT_PLAIN)
            .body(email.text_body)
            .map_err(|_| SendError::Permanent)?;

        match self.transport.send(message).await {
            Ok(_) => Ok(()),

            Err(error) if error.is_permanent() => Err(SendError::Permanent),

            Err(_) => Err(SendError::Transient),
        }
    }
}

//! Plain-text transactional email templates.
//!
//! Email content is user-facing and therefore written in French, the
//! primary language of the SmartCard interface. Plain text avoids HTML
//! injection through user-provided values such as display names.

use smartcard_application::iam::{EmailEnvelopeContent, EmailTemplate};

/// A rendered email, ready for the transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedEmail {
    pub subject: String,
    pub text_body: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplateError {
    MissingActionUrl,
}

pub fn render(content: &EmailEnvelopeContent) -> Result<RenderedEmail, TemplateError> {
    let greeting = match content.display_name.as_deref() {
        Some(name) if !name.trim().is_empty() => format!("Bonjour {name},"),
        _ => "Bonjour,".to_owned(),
    };

    match content.template {
        EmailTemplate::EmailVerification => {
            let action_url = content
                .action_url
                .as_deref()
                .ok_or(TemplateError::MissingActionUrl)?;

            let hours = content.expires_in_hours.unwrap_or(24);

            Ok(RenderedEmail {
                subject: "Confirmez votre adresse email SmartCard".to_owned(),
                text_body: format!(
                    "{greeting}\n\
                     \n\
                     Merci pour votre inscription sur SmartCard.\n\
                     \n\
                     Pour confirmer votre adresse email, ouvrez le lien suivant :\n\
                     {action_url}\n\
                     \n\
                     Ce lien expire dans {hours} heures et ne peut être utilisé \
                     qu'une seule fois.\n\
                     \n\
                     Si vous n'êtes pas à l'origine de cette demande, ignorez ce \
                     message : aucun compte ne sera activé.\n\
                     \n\
                     L'équipe SmartCard\n"
                ),
            })
        }

        EmailTemplate::AccountAlreadyExists => Ok(RenderedEmail {
            subject: "Tentative d'inscription sur SmartCard".to_owned(),
            text_body: format!(
                "{greeting}\n\
                 \n\
                 Une demande d'inscription a été faite avec votre adresse email, \
                 mais un compte SmartCard existe déjà pour cette adresse.\n\
                 \n\
                 Si c'est vous, connectez-vous ou réinitialisez votre mot de passe.\n\
                 \n\
                 Sinon, vous pouvez ignorer ce message : votre compte n'a pas été \
                 modifié.\n\
                 \n\
                 L'équipe SmartCard\n"
            ),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn content(template: EmailTemplate) -> EmailEnvelopeContent {
        EmailEnvelopeContent {
            template,
            recipient: "afi@example.tg".to_owned(),
            display_name: Some("Afi".to_owned()),
            action_url: Some("http://localhost:3000/verify-email#token=abc".to_owned()),
            expires_in_hours: Some(24),
        }
    }

    #[test]
    fn renders_verification_email() {
        let email = render(&content(EmailTemplate::EmailVerification)).unwrap();

        assert_eq!(email.subject, "Confirmez votre adresse email SmartCard");
        assert!(email.text_body.starts_with("Bonjour Afi,\n"));
        assert!(
            email
                .text_body
                .contains("http://localhost:3000/verify-email#token=abc")
        );
        assert!(email.text_body.contains("expire dans 24 heures"));
    }

    #[test]
    fn verification_email_requires_a_link() {
        let mut content = content(EmailTemplate::EmailVerification);

        content.action_url = None;

        assert_eq!(render(&content), Err(TemplateError::MissingActionUrl));
    }

    #[test]
    fn existing_account_notice_contains_no_link() {
        let mut content = content(EmailTemplate::AccountAlreadyExists);

        content.action_url = None;

        let email = render(&content).unwrap();

        assert!(!email.text_body.contains("http"));
    }

    #[test]
    fn uses_generic_greeting_without_name() {
        let mut content = content(EmailTemplate::AccountAlreadyExists);

        content.display_name = None;

        assert!(
            render(&content)
                .unwrap()
                .text_body
                .starts_with("Bonjour,\n")
        );
    }
}

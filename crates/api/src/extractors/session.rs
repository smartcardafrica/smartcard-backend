use axum::{extract::FromRequestParts, http::request::Parts};

use smartcard_domain::iam::{AuthLevel, SessionAudience};
use smartcard_infrastructure::{crypto::SecretToken, iam::ActorContext};

use crate::{
    context::AppContext,
    cookies::{self, ADMIN_SESSION_COOKIE, SESSION_COOKIE},
    error::{
        AppError,
        iam::{IamFailure, staff_failure},
    },
};

/// The authenticated customer of a request.
///
/// Built only from a session cookie validated against PostgreSQL:
/// handlers never trust identifiers sent in the request body.
#[derive(Debug, Clone)]
pub struct CurrentActor(pub ActorContext);

impl FromRequestParts<AppContext> for CurrentActor {
    type Rejection = IamFailure;

    async fn from_request_parts(
        parts: &mut Parts,
        context: &AppContext,
    ) -> Result<Self, Self::Rejection> {
        let Some(value) = cookies::read(&parts.headers, SESSION_COOKIE) else {
            return Err(AppError::auth_required().into());
        };

        // A malformed cookie is treated like an expired one.
        let Some(token) = SecretToken::parse(value) else {
            return Err(IamFailure::session_rejected(AppError::session_expired()));
        };

        let iam = context.iam().ok_or_else(AppError::unavailable)?;

        let actor = iam
            .authenticate(&token, SessionAudience::CustomerWeb)
            .await?;

        Ok(Self(actor))
    }
}

/// The session secret presented by the browser, if well formed.
///
/// Used by sign-in (rotation) and sign-out, which must work without a
/// valid session.
pub fn presented_session(parts_headers: &axum::http::HeaderMap) -> Option<SecretToken> {
    cookies::read(parts_headers, SESSION_COOKIE).and_then(SecretToken::parse)
}

/// The authenticated staff member of an administration request.
///
/// Built only from the staff session cookie, validated for the
/// `STAFF_WEB` audience. Staff sessions are always created after a
/// second factor; the extractor still refuses any other level.
#[derive(Debug, Clone)]
pub struct CurrentStaff(pub ActorContext);

impl FromRequestParts<AppContext> for CurrentStaff {
    type Rejection = IamFailure;

    async fn from_request_parts(
        parts: &mut Parts,
        context: &AppContext,
    ) -> Result<Self, Self::Rejection> {
        let Some(value) = cookies::read(&parts.headers, ADMIN_SESSION_COOKIE) else {
            return Err(AppError::auth_required().into());
        };

        let Some(token) = SecretToken::parse(value) else {
            return Err(IamFailure::session_rejected(AppError::session_expired()).staff());
        };

        let iam = context.iam().ok_or_else(AppError::unavailable)?;

        let actor = iam
            .authenticate(&token, SessionAudience::StaffWeb)
            .await
            .map_err(staff_failure)?;

        if actor.auth_level() != AuthLevel::Mfa {
            return Err(IamFailure::session_rejected(AppError::session_expired()).staff());
        }

        Ok(Self(actor))
    }
}

/// The staff session secret presented by the browser, if well formed.
pub fn presented_staff_session(headers: &axum::http::HeaderMap) -> Option<SecretToken> {
    cookies::read(headers, ADMIN_SESSION_COOKIE).and_then(SecretToken::parse)
}

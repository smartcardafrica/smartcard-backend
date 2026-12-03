use std::{convert::Infallible, net::SocketAddr};

use axum::{
    extract::{ConnectInfo, FromRequestParts},
    http::{header::USER_AGENT, request::Parts},
};

use smartcard_infrastructure::iam::RequestMeta;

use super::request_id::RequestId;
use crate::context::AppContext;

const MAX_USER_AGENT_BYTES: usize = 512;

/// Request metadata passed to IAM use cases.
///
/// The client IP comes from the TCP peer, or from `X-Forwarded-For` only
/// when the peer is a configured trusted proxy (`HTTP_TRUSTED_PROXIES`).
#[derive(Debug, Clone)]
pub struct Meta(pub RequestMeta);

impl FromRequestParts<AppContext> for Meta {
    type Rejection = Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        context: &AppContext,
    ) -> Result<Self, Self::Rejection> {
        let RequestId(request_id) = RequestId::from_request_parts(parts, context).await?;

        let user_agent = parts
            .headers
            .get(USER_AGENT)
            .and_then(|value| value.to_str().ok())
            .filter(|value| !value.is_empty() && value.len() <= MAX_USER_AGENT_BYTES)
            .map(str::to_owned);

        // Absent in tests that call the router directly.
        let client_ip =
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ConnectInfo(peer)| {
                    let forwarded_for = parts
                        .headers
                        .get("x-forwarded-for")
                        .and_then(|value| value.to_str().ok());

                    context
                        .config()
                        .http
                        .trusted_proxies
                        .client_ip(peer.ip(), forwarded_for)
                });

        Ok(Self(RequestMeta {
            request_id,
            user_agent,
            client_ip,
        }))
    }
}

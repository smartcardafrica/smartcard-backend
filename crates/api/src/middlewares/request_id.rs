use axum::{
    Router,
    extract::Request,
    http::HeaderName,
    middleware::{Next, from_fn},
    response::Response,
};

use tower_http::request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer};

use crate::config::environment::Environment;

const REQUEST_ID_HEADER: &str = "x-request-id";
const MAX_REQUEST_ID_LENGTH: usize = 128;

/// Checks whether an incoming request ID is safe to propagate.
fn is_valid_request_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_REQUEST_ID_LENGTH
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._:".contains(&byte))
}

/// Normalizes correlation headers at the public HTTP boundary.
async fn normalize_headers(mut request: Request, next: Next, environment: Environment) -> Response {
    let is_public_environment = environment.is_production() || environment.is_staging();

    let valid_request_id = request
        .headers()
        .get(REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok())
        .is_some_and(is_valid_request_id);

    // Generate a new request ID for untrusted public requests.
    if is_public_environment || !valid_request_id {
        request.headers_mut().remove(REQUEST_ID_HEADER);
    }

    // Public clients must not control trace IDs or sampling decisions.
    if is_public_environment {
        request.headers_mut().remove("traceparent");
        request.headers_mut().remove("tracestate");
        request.headers_mut().remove("baggage");
    }

    next.run(request).await
}

/// Installs request ID middleware around the application router.
pub fn with_request_ids(router: Router, environment: Environment) -> Router {
    let header = HeaderName::from_static(REQUEST_ID_HEADER);

    router
        .layer(PropagateRequestIdLayer::new(header.clone()))
        .layer(SetRequestIdLayer::new(header, MakeRequestUuid))
        .layer(from_fn(move |request: Request, next: Next| async move {
            normalize_headers(request, next, environment).await
        }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_request_ids() {
        assert!(is_valid_request_id("request-123"));
        assert!(is_valid_request_id("req_123.test:456"));
    }

    #[test]
    fn rejects_invalid_request_ids() {
        assert!(!is_valid_request_id(""));
        assert!(!is_valid_request_id("request with spaces"));
        assert!(!is_valid_request_id("request/token"));
        assert!(!is_valid_request_id(&"a".repeat(129)));
    }
}

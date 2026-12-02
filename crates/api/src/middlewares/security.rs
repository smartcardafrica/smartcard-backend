use axum::{
    extract::Request,
    http::{HeaderValue, header},
    middleware::Next,
    response::Response,
};

/// Adds defensive security headers to HTTP responses.
pub async fn apply(request: Request, next: Next, docs_enabled: bool) -> Response {
    let path = request.uri().path();

    let is_documentation = docs_enabled && (path == "/docs" || path.starts_with("/docs/"));

    let mut response = next.run(request).await;

    let headers = response.headers_mut();

    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );

    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));

    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));

    headers.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );

    // API responses must not enter shared browser or proxy caches.
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    // Apply a restrictive CSP to non-documentation responses.
    if !is_documentation {
        headers.insert(
            "content-security-policy",
            HeaderValue::from_static(
                "default-src 'none'; \
                 frame-ancestors 'none'; \
                 base-uri 'none'; \
                 form-action 'none'",
            ),
        );
    }

    response
}

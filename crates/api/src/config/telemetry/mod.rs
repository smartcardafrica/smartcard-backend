pub mod metrics;
pub mod otlp;
pub mod runtime;
pub mod settings;

use anyhow::Result;

use axum::{Router, middleware::from_fn_with_state};

use safe_http_telemetry::{
    axum_adapter::axum_telemetry_layer,
    policy::{CaptureProfile, RoutePattern, RoutePolicy, RoutePolicySet},
    runtime::queue::BoundedEventQueue,
    tower_integration::MiddlewareConfig,
};

use self::metrics::HttpMetrics;

/// Adds HTTP telemetry and metrics after route registration.
///
/// Request ID normalization must wrap this router.
pub fn instrument_router(
    mut router: Router,
    queue: Option<&BoundedEventQueue>,
    metrics: Option<&HttpMetrics>,
) -> Result<Router> {
    if let Some(metrics) = metrics {
        router = router.layer(from_fn_with_state(metrics.clone(), metrics::observe));
    }

    if let Some(queue) = queue {
        let mut policies = RoutePolicySet::new(CaptureProfile::Minimal);
        //TODO: add /metrics
        // Health probes do not require individual HTTP log events.
        for path in ["/health", "/health/live", "/health/ready"] {
            let policy =
                RoutePolicy::new(RoutePattern::exact(path), CaptureProfile::Minimal).exclude();

            policies.add_policy(policy)?;
        }

        let middleware_config = MiddlewareConfig {
            // The outer middleware already normalized this header.
            trust_incoming_request_id: true,

            // Do not capture client IP addresses.
            capture_client_ip: false,

            ..Default::default()
        };

        let layer = axum_telemetry_layer(queue.clone(), policies, middleware_config)?;

        router = router.layer(layer);
    }

    Ok(router)
}

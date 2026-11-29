use std::{fmt::Write, time::Instant};

use anyhow::Result;

use axum::{
    Router,
    extract::{MatchedPath, Request, State},
    http::{StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::get,
};

use prometheus::{HistogramOpts, HistogramVec, IntCounterVec, Opts, Registry, TextEncoder};

use safe_http_telemetry::core::telemetry::InternalTelemetry;

#[derive(Clone)]
pub struct HttpMetrics {
    registry: Registry,
    requests: IntCounterVec,
    duration: HistogramVec,
    internal: InternalTelemetry,
}

impl HttpMetrics {
    /// Creates an isolated Prometheus registry for the application.
    pub fn new(internal: InternalTelemetry) -> Result<Self> {
        let registry = Registry::new();

        let labels = &["method", "route", "status"];

        let requests = IntCounterVec::new(
            Opts::new(
                "smartcard_http_requests_total",
                "HTTP responses by route and status",
            ),
            labels,
        )?;

        let duration = HistogramVec::new(
            HistogramOpts::new(
                "smartcard_http_response_duration_seconds",
                "Time until HTTP response headers are available",
            )
            .buckets(vec![
                0.005, 0.01, 0.025, 0.05, 0.1, 0.2, 0.3, 0.5, 1.0, 2.5, 5.0, 10.0,
            ]),
            labels,
        )?;

        registry.register(Box::new(requests.clone()))?;
        registry.register(Box::new(duration.clone()))?;

        Ok(Self {
            registry,
            requests,
            duration,
            internal,
        })
    }

    /// Builds the private metrics router.
    pub fn router(&self) -> Router {
        Router::new()
            .route("/metrics", get(scrape))
            .with_state(self.clone())
    }

    /// Records one HTTP response using low-cardinality labels.
    pub fn record(&self, method: &str, route: &str, status: u16, seconds: f64) {
        let method = match method {
            "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS" => method,

            _ => "OTHER",
        };

        let status = status.to_string();

        let labels = &[method, route, status.as_str()];

        self.requests.with_label_values(labels).inc();

        self.duration.with_label_values(labels).observe(seconds);
    }

    /// Renders application metrics and telemetry snapshots.
    pub fn render(&self) -> Result<String> {
        let mut output = TextEncoder::new().encode_to_string(&self.registry.gather())?;

        let snapshot = self.internal.snapshot();

        // Export cumulative values without incrementing them again.
        let counters = [
            ("observed_requests_total", snapshot.observed_requests),
            ("excluded_requests_total", snapshot.excluded_requests),
            ("completed_requests_total", snapshot.completed_requests),
            ("failed_requests_total", snapshot.failed_requests),
            ("timed_out_requests_total", snapshot.timed_out_requests),
            ("cancelled_requests_total", snapshot.cancelled_requests),
            ("accepted_events_total", snapshot.accepted_events),
            ("rejected_events_total", snapshot.rejected_events),
            ("dropped_events_total", snapshot.dropped_events),
            ("redacted_values_total", snapshot.redacted_values),
            ("exported_events_total", snapshot.exported_events),
            ("failed_batches_total", snapshot.failed_batches),
            ("export_retries_total", snapshot.export_retries),
            ("drain_timeouts_total", snapshot.drain_timeouts),
        ];

        for (name, value) in counters {
            writeln!(output, "# TYPE smartcard_telemetry_{name} counter")?;

            writeln!(output, "smartcard_telemetry_{name} {value}")?;
        }

        let gauges = [
            ("active_requests", snapshot.active_requests),
            ("pending_export_events", snapshot.pending_export_events),
            ("in_flight_batches", snapshot.in_flight_batches),
        ];

        for (name, value) in gauges {
            writeln!(output, "# TYPE smartcard_telemetry_{name} gauge")?;

            writeln!(output, "smartcard_telemetry_{name} {value}")?;
        }

        Ok(output)
    }
}

/// Measures the time required to produce HTTP response headers.
pub async fn observe(State(metrics): State<HttpMetrics>, request: Request, next: Next) -> Response {
    let method = request.method().as_str().to_owned();

    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or_else(|| "unmatched".to_owned(), |path| path.as_str().to_owned());

    let started_at = Instant::now();

    let response = next.run(request).await;

    metrics.record(
        &method,
        &route,
        response.status().as_u16(),
        started_at.elapsed().as_secs_f64(),
    );

    response
}

/// Returns metrics using the Prometheus text exposition format.
async fn scrape(State(metrics): State<HttpMetrics>) -> Response {
    match metrics.render() {
        Ok(body) => (
            [(
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )],
            body,
        )
            .into_response(),

        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshots_are_not_double_counted() {
        let internal = InternalTelemetry::new();

        let metrics = HttpMetrics::new(internal.clone()).unwrap();

        internal.record_event_dropped();

        metrics.record("GET", "/hello", 200, 0.01);

        let first = metrics.render().unwrap();

        assert_eq!(first, metrics.render().unwrap());

        assert!(first.contains("smartcard_telemetry_dropped_events_total 1"));

        assert!(first.contains("smartcard_http_response_duration_seconds_bucket"));
    }
}

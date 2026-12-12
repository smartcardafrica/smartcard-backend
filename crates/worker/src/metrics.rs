//! Prometheus metrics of the worker, served on a private listener.
//!
//! Labels have a fixed, small set of values (outcome, status, purge
//! target): never an event identifier, an email address or a user.

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;
use axum::{
    Router,
    extract::State,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use prometheus::{Gauge, IntCounter, IntCounterVec, IntGaugeVec, Opts, Registry, TextEncoder};
use smartcard_infrastructure::{
    outbox::OutboxBacklog,
    retention::{PurgeTarget, PurgedRows},
};

use crate::processor::RunOutcome;

const OUTBOX_OUTCOMES: [&str; 3] = ["processed", "failure_recorded", "lease_lost"];
const PURGE_OUTCOMES: [&str; 2] = ["success", "failure"];

#[derive(Clone)]
pub struct WorkerMetrics {
    registry: Registry,
    outbox_events: IntCounterVec,
    iteration_errors: IntCounter,
    outbox_backlog: IntGaugeVec,
    purged_rows: IntCounterVec,
    purge_runs: IntCounterVec,
    last_purge_success: Gauge,
}

impl WorkerMetrics {
    /// Creates an isolated registry with every worker metric.
    pub fn new() -> Result<Self> {
        let registry = Registry::new();

        let outbox_events = IntCounterVec::new(
            Opts::new(
                "smartcard_worker_outbox_events_total",
                "Outbox events handled, by outcome",
            ),
            &["outcome"],
        )?;

        let iteration_errors = IntCounter::new(
            "smartcard_worker_iteration_errors_total",
            "Processing iterations that failed on a database error",
        )?;

        let outbox_backlog = IntGaugeVec::new(
            Opts::new(
                "smartcard_worker_outbox_events",
                "Outbox events waiting for delivery (pending) or abandoned (dead)",
            ),
            &["status"],
        )?;

        let purged_rows = IntCounterVec::new(
            Opts::new(
                "smartcard_worker_purged_rows_total",
                "Expired rows deleted by the purge, by target",
            ),
            &["target"],
        )?;

        let purge_runs = IntCounterVec::new(
            Opts::new(
                "smartcard_worker_purge_runs_total",
                "Purge runs, by outcome",
            ),
            &["outcome"],
        )?;

        let last_purge_success = Gauge::new(
            "smartcard_worker_last_purge_success_timestamp_seconds",
            "Unix time of the last successful purge run",
        )?;

        registry.register(Box::new(outbox_events.clone()))?;
        registry.register(Box::new(iteration_errors.clone()))?;
        registry.register(Box::new(outbox_backlog.clone()))?;
        registry.register(Box::new(purged_rows.clone()))?;
        registry.register(Box::new(purge_runs.clone()))?;
        registry.register(Box::new(last_purge_success.clone()))?;

        // Every label value exists from start-up at zero, so `increase()`
        // and alerts work before the first event of each kind.
        for outcome in OUTBOX_OUTCOMES {
            outbox_events.with_label_values(&[outcome]);
        }

        for outcome in PURGE_OUTCOMES {
            purge_runs.with_label_values(&[outcome]);
        }

        for target in PurgeTarget::ALL {
            purged_rows.with_label_values(&[target.as_str()]);
        }

        Ok(Self {
            registry,
            outbox_events,
            iteration_errors,
            outbox_backlog,
            purged_rows,
            purge_runs,
            last_purge_success,
        })
    }

    /// Records one processing iteration (idle iterations are not counted).
    pub fn record_iteration(&self, outcome: &Result<RunOutcome, sqlx::Error>) {
        let label = match outcome {
            Ok(RunOutcome::Idle) => return,
            Ok(RunOutcome::Processed) => "processed",
            Ok(RunOutcome::FailureRecorded) => "failure_recorded",
            Ok(RunOutcome::LeaseLost) => "lease_lost",
            Err(_) => {
                self.iteration_errors.inc();
                return;
            }
        };

        self.outbox_events.with_label_values(&[label]).inc();
    }

    pub fn record_backlog(&self, backlog: OutboxBacklog) {
        self.outbox_backlog
            .with_label_values(&["pending"])
            .set(backlog.pending);

        self.outbox_backlog
            .with_label_values(&["dead"])
            .set(backlog.dead);
    }

    pub fn record_purge(&self, outcome: &Result<Vec<PurgedRows>, sqlx::Error>) {
        match outcome {
            Ok(report) => {
                for purged in report {
                    self.purged_rows
                        .with_label_values(&[purged.target.as_str()])
                        .inc_by(purged.rows);
                }

                self.purge_runs.with_label_values(&["success"]).inc();

                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|elapsed| elapsed.as_secs_f64())
                    .unwrap_or_default();

                self.last_purge_success.set(now);
            }

            Err(_) => self.purge_runs.with_label_values(&["failure"]).inc(),
        }
    }

    /// Text exposition format.
    pub fn render(&self) -> Result<String> {
        Ok(TextEncoder::new().encode_to_string(&self.registry.gather())?)
    }

    /// Router of the private metrics listener.
    pub fn router(&self) -> Router {
        Router::new()
            .route("/metrics", get(scrape))
            .with_state(self.clone())
    }
}

async fn scrape(State(metrics): State<WorkerMetrics>) -> Response {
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
    fn renders_low_cardinality_metrics() {
        let metrics = WorkerMetrics::new().unwrap();

        metrics.record_iteration(&Ok(RunOutcome::Processed));
        metrics.record_iteration(&Ok(RunOutcome::Processed));
        metrics.record_iteration(&Ok(RunOutcome::Idle));
        metrics.record_iteration(&Err(sqlx::Error::PoolTimedOut));

        metrics.record_backlog(OutboxBacklog {
            pending: 3,
            dead: 1,
        });

        metrics.record_purge(&Ok(vec![PurgedRows {
            target: PurgeTarget::Sessions,
            rows: 42,
            truncated: false,
        }]));

        let output = metrics.render().unwrap();

        for line in [
            "smartcard_worker_outbox_events_total{outcome=\"processed\"} 2",
            "smartcard_worker_iteration_errors_total 1",
            "smartcard_worker_outbox_events{status=\"pending\"} 3",
            "smartcard_worker_outbox_events{status=\"dead\"} 1",
            "smartcard_worker_purged_rows_total{target=\"sessions\"} 42",
            "smartcard_worker_purge_runs_total{outcome=\"success\"} 1",
        ] {
            assert!(output.contains(line), "{line}\n{output}");
        }

        // Idle iterations are not events.
        assert!(!output.contains("outcome=\"idle\""));
    }

    #[test]
    fn label_values_exist_before_the_first_event() {
        let output = WorkerMetrics::new().unwrap().render().unwrap();

        for line in [
            "smartcard_worker_outbox_events_total{outcome=\"lease_lost\"} 0",
            "smartcard_worker_purge_runs_total{outcome=\"failure\"} 0",
            "smartcard_worker_purged_rows_total{target=\"outbox_published\"} 0",
        ] {
            assert!(output.contains(line), "{line}\n{output}");
        }
    }

    #[test]
    fn failed_purges_do_not_move_the_success_time() {
        let metrics = WorkerMetrics::new().unwrap();

        metrics.record_purge(&Err(sqlx::Error::PoolTimedOut));

        let output = metrics.render().unwrap();

        assert!(output.contains("smartcard_worker_purge_runs_total{outcome=\"failure\"} 1"));
        assert!(output.contains("smartcard_worker_last_purge_success_timestamp_seconds 0"));
    }
}

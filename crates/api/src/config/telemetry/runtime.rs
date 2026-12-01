use std::time::Duration;

use anyhow::{Context, Result};

use axum::Router;

use opentelemetry_sdk::trace::SdkTracerProvider;

use safe_http_telemetry::{
    config::ServiceConfig,
    core::{event::TelemetryEvent, telemetry::InternalTelemetry},
    loki::{
        config::LokiConfig,
        exporter::{LokiExporter, LokiExporterHandle},
    },
    runtime::queue::{BoundedEventQueue, QueueConfig},
};

use tokio::{io::AsyncWriteExt, net::TcpListener, task::JoinHandle};

use crate::config::{log, settings::Config};

use super::{instrument_router, metrics::HttpMetrics, otlp};

/// Owns the observability resources for the application lifetime.
pub struct TelemetryRuntime {
    queue: Option<BoundedEventQueue>,
    provider: Option<SdkTracerProvider>,
    sink: Option<Sink>,
    metrics_task: Option<JoinHandle<()>>,
}

/// Exactly one consumer pipeline owns the HTTP event queue.
enum Sink {
    Loki(LokiExporterHandle),
    Console(JoinHandle<()>),
}

impl TelemetryRuntime {
    /// Initializes observability and instruments the HTTP router.
    pub async fn start(config: &Config, router: Router) -> Result<(Self, Router)> {
        let internal = InternalTelemetry::new();

        // Create a bounded queue only when telemetry is enabled.
        let queue = config
            .telemetry
            .enabled
            .then(|| {
                BoundedEventQueue::new(
                    QueueConfig::new(config.telemetry.http.queue_capacity),
                    internal.clone(),
                )
            })
            .transpose()?;

        // Create an isolated metrics registry.
        let metrics = config
            .telemetry
            .metrics
            .enabled
            .then(|| HttpMetrics::new(internal))
            .transpose()?;

        let router = instrument_router(router, queue.as_ref(), metrics.as_ref())?;

        // Bind the metrics listener before starting workers.
        let metrics_listener = if metrics.is_some() {
            let listener = TcpListener::bind(config.telemetry.metrics.address())
                .await
                .context("Failed to bind metrics listener")?;

            Some(listener)
        } else {
            None
        };

        // Prepare the Loki exporter without starting network workers.
        let exporter = if config.telemetry.loki.enabled {
            let queue = queue.as_ref().context("Loki requires a telemetry queue")?;

            let service = ServiceConfig {
                name: config.app.name.clone(),

                environment: config.app.environment.to_string(),

                version: config.app.version.to_owned(),

                region: None,
            };

            let mut loki = LokiConfig::new(config.telemetry.loki.endpoint.as_str())?;

            // Configure bounded batching.
            loki.batch.max_events = 100;

            loki.batch.flush_interval = Duration::from_millis(250);

            // Prevent indefinitely blocked export requests.
            loki.request_timeout = Duration::from_secs(2);

            loki.retry.max_retries = 2;

            loki.shutdown.deadline = Duration::from_secs(5);

            Some(LokiExporter::new(loki, service, queue.clone(), 1)?)
        } else {
            None
        };

        // Initialize the optional OpenTelemetry provider.
        let provider = otlp::provider(config)?;

        // Business events are exported only when Loki is configured.
        let loki_queue = if exporter.is_some() {
            queue.as_ref()
        } else {
            None
        };

        // Install a single global tracing subscriber.
        if let Err(error) = log::setup(&config.log, loki_queue, provider.as_ref()) {
            // Release tracing resources if subscriber initialization fails.
            if let Some(provider) = provider {
                let _ = tokio::task::spawn_blocking(move || {
                    provider.shutdown_with_timeout(Duration::from_secs(5))
                })
                .await;
            }

            return Err(error);
        }

        // Start exactly one consumer for the shared event queue.
        let sink = match exporter {
            Some(exporter) => Some(Sink::Loki(exporter.start())),

            None => queue
                .as_ref()
                .map(|queue| Sink::Console(start_console(queue))),
        };

        // Start the private metrics server.
        let metrics_task = metrics_listener.zip(metrics).map(|(listener, metrics)| {
            tokio::spawn(async move {
                if axum::serve(listener, metrics.router()).await.is_err() {
                    // Avoid recursive exporter logging.
                    eprintln!("Metrics server stopped unexpectedly");
                }
            })
        });

        let runtime = Self {
            queue,
            provider,
            sink,
            metrics_task,
        };

        Ok((runtime, router))
    }

    /// Releases observability resources after the HTTP server stops.
    pub async fn shutdown(self) {
        // Stop accepting metric scrapes.
        if let Some(task) = self.metrics_task {
            task.abort();

            let _ = task.await;
        }

        // Flush remaining spans without blocking Tokio worker threads.
        if let Some(provider) = self.provider {
            let result = tokio::task::spawn_blocking(move || {
                provider.shutdown_with_timeout(Duration::from_secs(5))
            })
            .await;

            match result {
                Ok(Ok(())) => {}

                _ => {
                    eprintln!("OTLP shutdown incomplete");
                }
            }
        }

        // Close and drain the active event consumer.
        match self.sink {
            Some(Sink::Loki(handle)) => {
                let report = handle.shutdown().await;

                eprintln!("Loki shutdown: {report:?}");
            }

            Some(Sink::Console(mut task)) => {
                if let Some(queue) = self.queue {
                    queue.close();
                }

                let result = tokio::time::timeout(Duration::from_secs(5), &mut task).await;

                match result {
                    Ok(Ok(())) => {}

                    Ok(Err(_)) => {
                        eprintln!("Console telemetry worker failed");
                    }

                    Err(_) => {
                        task.abort();

                        let _ = task.await;

                        eprintln!("Console telemetry drain deadline exceeded");
                    }
                }
            }

            None => {}
        }
    }
}

/// Consumes HTTP events locally when Loki export is disabled.
fn start_console(queue: &BoundedEventQueue) -> JoinHandle<()> {
    let receiver = queue.receiver();

    let internal = queue.telemetry();

    tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();

        while let Some(event) = receiver.recv().await {
            let serialized = match event {
                TelemetryEvent::Http(event) => serde_json::to_vec(&*event),

                TelemetryEvent::Business(event) => serde_json::to_vec(&*event),
            };

            let Ok(mut line) = serialized else {
                internal.record_event_dropped();

                continue;
            };

            // Write one complete JSON event per line.
            line.push(b'\n');

            if stdout.write_all(&line).await.is_err() {
                internal.record_event_dropped();
            }
        }

        let _ = stdout.flush().await;
    })
}

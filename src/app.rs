use std::net::{IpAddr, SocketAddr};

use anyhow::{Context, Result};

use axum::{Router, middleware::from_fn, routing::get};

use tokio::net::TcpListener;

use utoipa::OpenApi;
use utoipa_swagger_ui::SwaggerUi;

use crate::{
    config::{
        environment::Environment,
        log::LogFormat,
        settings::{Config, print_startup_banner},
        telemetry::runtime::TelemetryRuntime,
    },
    controllers::{health, hello},
    error::normalize_errors,
    middlewares::request_id::with_request_ids,
    openapi::ApiDoc,
};

/// Builds the application routes without external dependencies.
fn base_router() -> Router {
    Router::new()
        .route("/health", get(health::health_handler))
        .route("/hello", get(hello::hello_handler))
        .merge(SwaggerUi::new("/swagger-ui").url("/api-docs/openapi.json", ApiDoc::openapi()))
        .layer(from_fn(normalize_errors))
}

/// Builds a standalone router for HTTP integration tests.
///
/// This function does not install global subscribers or exporters.
pub fn build_router() -> Router {
    with_request_ids(base_router(), Environment::Testing)
}

pub struct App;

impl App {
    /// Loads configuration and runs the application.
    pub async fn run() -> Result<()> {
        // Load local environment variables when available.
        match dotenvy::dotenv() {
            Ok(_) => {}

            Err(dotenvy::Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {}

            Err(error) => {
                return Err(error).context("Failed to load .env configuration");
            }
        }

        // Load and validate application configuration.
        let config = Config::from_env()?;

        let address = config.server.address();

        // Bind the application listener.
        let listener = TcpListener::bind(address)
            .await
            .with_context(|| format!("Failed to bind server to {address}"))?;

        let local_address = listener
            .local_addr()
            .context("Failed to read server address")?;

        // Initialize observability and instrument the application.
        let (runtime, router) = TelemetryRuntime::start(&config, base_router()).await?;

        // Request IDs must be normalized before telemetry runs.
        let router = with_request_ids(router, config.app.environment);

        tracing::info!(
            service = %config.app.name,
            environment = %config.app.environment,
            version = config.app.version,
            address = %local_address,
            telemetry_enabled = config.telemetry.enabled,
            loki_enabled = config.telemetry.loki.enabled,
            metrics_enabled = config.telemetry.metrics.enabled,
            otlp_enabled = config.telemetry.otlp.enabled,
            "SmartCard API started"
        );

        // Keep JSON output free from development banners.
        if config.app.environment.is_development() && config.log.format == LogFormat::Pretty {
            let display_host = match local_address.ip() {
                IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),

                IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),

                ip => ip,
            };

            let display_address = SocketAddr::new(display_host, local_address.port());

            let base_url = format!("http://{display_address}");

            print_startup_banner(&base_url);
        }

        // Stop accepting connections when a shutdown signal arrives.
        let result = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown_signal())
        .await;

        tracing::info!("SmartCard API stopping");

        // Release observability resources after serving requests.
        runtime.shutdown().await;

        result.context("Axum server failed")
    }
}

/// Waits for CTRL+C or a Unix SIGTERM signal.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        if let Ok(mut terminate) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}

                _ = terminate.recv() => {}
            }

            return;
        }
    }

    let _ = tokio::signal::ctrl_c().await;
}

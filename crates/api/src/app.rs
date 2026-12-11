use std::net::{IpAddr, SocketAddr};

use anyhow::{Context, Result};
use axum::Router;
use std::time::Duration;
use tokio::net::TcpListener;

use smartcard_infrastructure::database;

use crate::{
    config::{
        log::LogFormat,
        settings::{Config, print_startup_banner},
        telemetry::runtime::TelemetryRuntime,
    },
    context::AppContext,
    middlewares::request_id::with_request_ids,
    router, server,
};

/// Builds an isolated application router for integration tests.
pub fn build_router() -> Router {
    let context = AppContext::new(Config::for_testing());

    context.set_ready(true);

    router::build_with_context(&context)
}

pub struct App;

impl App {
    /// Initializes and runs the SmartCard application.
    pub async fn run() -> Result<()> {
        load_dotenv()?;

        // Load and validate configuration before binding listeners.
        let config = Config::from_env()?;

        // Initialize mandatory PostgreSQL resources before binding listeners.
        let pool = database::connect(&config.database).await?;

        // Create application state with the validated database pool.
        let context = AppContext::with_database(config.clone(), pool.clone())?;

        let address = config.server.address();

        let listener = TcpListener::bind(address)
            .await
            .with_context(|| format!("Failed to bind server to {address}"))?;

        let local_address = listener
            .local_addr()
            .context("Failed to read server address")?;

        // Build application routes and HTTP middleware.
        let base_router = router::build_base(&context);

        // Initialize the observability pipeline from LOT-01.
        let (runtime, router) = TelemetryRuntime::start(&config, base_router).await?;

        // Correlation headers must be normalized before telemetry.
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
            docs_enabled = config.http.docs_enabled,
            database_max_connections = config.database.max_connections,
            database_min_connections = config.database.min_connections,
            "SmartCard API initialized"
        );

        // Show development documentation links only when available.
        if config.app.environment.is_development()
            && config.log.format == LogFormat::Pretty
            && config.http.docs_enabled
        {
            print_startup_banner(&display_base_url(local_address));
        }

        // Serve requests and manage application readiness.
        let result = server::serve(listener, router, context, server::shutdown_signal()).await;

        tracing::info!("SmartCard API stopping");

        if database::shutdown(&pool, Duration::from_secs(5)).await {
            tracing::info!("PostgreSQL pool closed");
        } else {
            tracing::warn!("PostgreSQL pool shutdown deadline exceeded");
        }

        // Always release telemetry resources after serving traffic.
        runtime.shutdown().await;

        result
    }
}

/// Loads a local dotenv file when present.
pub fn load_dotenv() -> Result<()> {
    match dotenvy::dotenv() {
        Ok(_) => Ok(()),

        Err(dotenvy::Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),

        Err(error) => Err(error).context("Failed to load .env configuration"),
    }
}

/// Converts wildcard listener addresses into browser-friendly URLs.
fn display_base_url(address: SocketAddr) -> String {
    let host = match address.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),

        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),

        ip => ip,
    };

    let address = SocketAddr::new(host, address.port());

    format!("http://{address}")
}

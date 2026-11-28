use crate::config::settings::{Config, print_startup_banner};
use crate::config::{log, telemetry};
use crate::controllers::{health, hello};
use crate::error::normalize_errors;
use crate::openapi::ApiDoc;
use anyhow::{Context, Result};
use axum::middleware::from_fn;
use axum::{Router, http::HeaderName, routing::get};
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tower_http::{
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
    trace::TraceLayer,
};
use utoipa::OpenApi;
use utoipa_swagger_ui::SwaggerUi;

pub fn build_router() -> Router {
    let request_id_header = HeaderName::from_static("x-request-id");

    Router::new()
        .route("/health", get(health::health_handler))
        .route("/hello", get(hello::hello_handler))
        .merge(SwaggerUi::new("/swagger-ui").url("/api-docs/openapi.json", ApiDoc::openapi()))
        .layer(from_fn(normalize_errors))
        .layer(PropagateRequestIdLayer::new(request_id_header.clone()))
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(telemetry::make_span_with)
                .on_response(telemetry::on_response)
                .on_failure(telemetry::on_failure),
        )
        .layer(SetRequestIdLayer::new(request_id_header, MakeRequestUuid))
}

pub struct App;

impl App {
    pub async fn run() -> Result<()> {
        match dotenvy::dotenv() {
            Ok(_) => {}
            Err(dotenvy::Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).context("Failed to load .env configuration");
            }
        }

        let config = Config::from_env()?;

        log::setup(&config.log)?;

        tracing::info!(
            enabled = config.telemetry.enabled,
            loki_configured = config.telemetry.loki.enabled,
            metrics_configured = config.telemetry.metrics.enabled,
            otlp_configured = config.telemetry.otlp.enabled,
            queue_capacity = config.telemetry.http.queue_capacity,
            sample_ratio = config.telemetry.otlp.sample_ratio,
            "Telemetry configuration loaded"
        );

        let address = config.server.address();

        let listener = TcpListener::bind(address)
            .await
            .with_context(|| format!("Failed to bind server to {address}"))?;

        let local_address = listener
            .local_addr()
            .context("Failed to read server address")?;

        tracing::info!(
            service = %config.app.name,
            environment = %config.app.environment,
            version = config.app.version,
            address = %local_address,
            "SmartCard API started"
        );

        if config.app.environment.is_development() {
            let display_host = match local_address.ip() {
                std::net::IpAddr::V4(ip) if ip.is_unspecified() => {
                    std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                }

                std::net::IpAddr::V6(ip) if ip.is_unspecified() => {
                    std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
                }

                ip => ip,
            };

            let display_address = SocketAddr::new(display_host, local_address.port());

            let base_url = format!("http://{display_address}");

            print_startup_banner(&base_url);
        }

        axum::serve(
            listener,
            build_router().into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .context("Axum server failed")?;

        Ok(())
    }
}

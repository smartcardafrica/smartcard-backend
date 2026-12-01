use std::time::Duration;

use anyhow::Result;

use opentelemetry::KeyValue;

use opentelemetry_otlp::{SpanExporter, WithExportConfig};

use opentelemetry_sdk::{
    Resource,
    trace::{Sampler, SdkTracerProvider},
};

use crate::config::settings::Config;

/// Builds an optional OpenTelemetry tracer provider.
///
/// This function must be called inside the Tokio runtime.
pub fn provider(config: &Config) -> Result<Option<SdkTracerProvider>> {
    if !config.telemetry.enabled || !config.telemetry.otlp.enabled {
        return Ok(None);
    }

    let otlp = &config.telemetry.otlp;

    // Export spans to the collector using OTLP/gRPC.
    let exporter = SpanExporter::builder()
        .with_tonic()
        .with_endpoint(otlp.endpoint.as_str())
        .with_timeout(Duration::from_secs(3))
        .build()?;

    // Identify the service producing the traces.
    let resource = Resource::builder()
        .with_service_name(otlp.service_name.clone())
        .with_attributes([
            KeyValue::new("service.version", config.app.version),
            KeyValue::new(
                "deployment.environment.name",
                config.app.environment.to_string(),
            ),
        ])
        .build();

    // Inherit parent sampling decisions for distributed traces.
    let sampler = Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(otlp.sample_ratio)));

    // Batch processing keeps network exports off the HTTP request path.
    let provider = SdkTracerProvider::builder()
        .with_resource(resource)
        .with_sampler(sampler)
        .with_batch_exporter(exporter)
        .build();

    Ok(Some(provider))
}

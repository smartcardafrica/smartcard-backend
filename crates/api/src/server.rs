use std::{
    future::{Future, IntoFuture},
    net::SocketAddr,
};

use anyhow::{Context, Result};
use axum::Router;

use tokio::{net::TcpListener, sync::oneshot, time::timeout};

use crate::context::AppContext;

/// Serves HTTP traffic until the shutdown signal resolves.
///
/// The application becomes not ready before graceful draining starts.
pub async fn serve<F>(
    listener: TcpListener,
    router: Router,
    context: AppContext,
    signal: F,
) -> Result<()>
where
    F: Future<Output = ()> + Send,
{
    let drain_timeout = context.config().http.shutdown_timeout;

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let server = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        let _ = shutdown_rx.await;
    })
    .into_future();

    tokio::pin!(server);

    // All required startup resources have been initialized.
    context.set_ready(true);

    tokio::select! {
        result = &mut server => {
            context.set_ready(false);

            result.context("Axum server failed")
        }

        _ = signal => {
            // Withdraw application readiness before draining connections.
            context.set_ready(false);

            tracing::info!(
                "HTTP server graceful shutdown started"
            );

            let _ = shutdown_tx.send(());

            match timeout(
                drain_timeout,
                &mut server,
            )
            .await
            {
                Ok(result) => {
                    result.context("HTTP server shutdown failed")
                }

                Err(_) => {
                    tracing::warn!(
                        timeout_seconds = drain_timeout.as_secs_f64(),
                        "HTTP server drain deadline exceeded"
                    );

                    anyhow::bail!(
                        "HTTP server drain deadline exceeded"
                    );
                }
            }
        }
    }
}

/// Waits for an operating system shutdown signal.
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    result = tokio::signal::ctrl_c() => {
                        if result.is_err() {
                            tracing::error!(
                                "Failed to receive CTRL+C signal"
                            );
                        }
                    }

                    _ = terminate.recv() => {}
                }

                return;
            }

            Err(_) => {
                tracing::warn!("SIGTERM handler unavailable");
            }
        }
    }

    if tokio::signal::ctrl_c().await.is_err() {
        tracing::error!("Failed to receive shutdown signal");
    }
}

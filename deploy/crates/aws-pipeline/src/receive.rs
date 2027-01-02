use std::io;
use std::sync::Arc;

use ingest::Endpoint;
use tokio::net::TcpListener;

use crate::Stopping;

/// Takes logs over HTTP, and answers every request that has begun before it stops. Whoever stands before it must end the
/// TLS connection.
pub async fn receive(
    listener: TcpListener,
    endpoint: Endpoint,
    mut stopping: Stopping,
) -> io::Result<()> {
    axum::serve(listener, ingest::router(Arc::new(endpoint)))
        .with_graceful_shutdown(async move { stopping.wanted().await })
        .await
}

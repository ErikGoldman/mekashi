use std::io;
use std::sync::Arc;

use axum::Router;
use axum::routing::get;
use ingest::Endpoint;
use tokio::net::TcpListener;

use crate::Stopping;

/// Asks nothing of AWS. During an outage there, a load balancer would otherwise replace every process.
const IS_RUNNING: &str = "/healthz";

/// Takes logs over HTTP, and answers every request that has begun before it stops. Whoever stands before it must end the
/// TLS connection.
pub async fn receive(
    listener: TcpListener,
    endpoint: Endpoint,
    mut stopping: Stopping,
) -> io::Result<()> {
    let router: Router = ingest::router(Arc::new(endpoint)).route(IS_RUNNING, get(|| async {}));
    axum::serve(listener, router)
        .with_graceful_shutdown(async move { stopping.wanted().await })
        .await
}

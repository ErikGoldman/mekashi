use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use local_pipeline::{LocalPipeline, LocalStage, PipelineSettings, router};
use tokio::net::TcpListener;

/// Runs the pipeline on this machine and shows it at http://127.0.0.1:4600.
#[derive(Parser)]
struct Arguments {
    /// Where the data is kept. Delete the folder to start over.
    #[arg(long, default_value = ".local-data")]
    data: PathBuf,
    /// 0 picks a free port.
    #[arg(long, default_value_t = 4600)]
    port: u16,
    /// The Python program that reads and writes the tables. `make setup` installs it.
    #[arg(long, default_value = ".venv/bin/storage-worker")]
    storage_worker: PathBuf,
    /// The programs of the core. `make stages` builds those that are needed.
    #[arg(long, default_value = "core/.bazel/bin")]
    programs: PathBuf,
    /// How long the batcher waits between batches. A longer wait puts more requests in one file.
    #[arg(long, default_value_t = 2000)]
    batch_interval_ms: u64,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();
    let arguments = Arguments::parse();
    // Only this machine can connect, because the page has no login and the credential is public.
    let listener = TcpListener::bind(("127.0.0.1", arguments.port)).await?;
    let pipeline = Arc::new(
        LocalPipeline::open(PipelineSettings {
            data: arguments.data,
            storage_worker: arguments.storage_worker,
            programs: arguments.programs,
            batch_interval: Duration::from_millis(arguments.batch_interval_ms),
        })
        .await?,
    );
    println!("listening on http://{}", listener.local_addr()?);
    for stage in LocalStage::ALL {
        tokio::spawn(pipeline.clone().keep_running(stage));
    }
    tokio::spawn(pipeline.clone().run_sweepers());
    axum::serve(listener, router(pipeline)).await?;
    Ok(())
}

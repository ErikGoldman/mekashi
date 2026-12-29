use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use local_pipeline::{
    LocalPipeline, LocalStage, PipelineSettings, model_providers, parser_sandbox, router,
};
use parsers::run_in_sandbox;
use tokio::net::TcpListener;

/// Runs the pipeline on this machine and shows it at http://127.0.0.1:4600.
#[derive(Parser)]
struct Arguments {
    #[command(subcommand)]
    part: Option<Part>,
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
    /// How long a new case waits for more signals before it is investigated.
    #[arg(long, default_value_t = 10_000)]
    wait_for_more_ms: u64,
}

#[derive(Clone, Copy, Subcommand)]
enum Part {
    /// The process that runs a parser. The pipeline starts it by itself.
    ParserSandbox,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments = Arguments::parse();
    match arguments.part {
        // Before there is a second thread, because only the calling one gives up its rights.
        Some(Part::ParserSandbox) => Ok(run_in_sandbox()?),
        None => run_pipeline(arguments),
    }
}

#[tokio::main]
async fn run_pipeline(arguments: Arguments) -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();
    // Only this machine can connect, because the page has no login and the credential is public.
    let listener = TcpListener::bind(("127.0.0.1", arguments.port)).await?;
    let pipeline = Arc::new(
        LocalPipeline::open(PipelineSettings {
            data: arguments.data,
            storage_worker: arguments.storage_worker,
            programs: arguments.programs,
            // Still this very program after somebody built a newer one.
            parser_sandbox: parser_sandbox("/proc/self/exe".into()),
            model_providers: model_providers(),
            batch_interval: Duration::from_millis(arguments.batch_interval_ms),
            wait_for_more: Duration::from_millis(arguments.wait_for_more_ms),
        })
        .await?,
    );
    pipeline.show_alerts_at(listener.local_addr()?).await?;
    println!("listening on http://{}", listener.local_addr()?);
    for stage in LocalStage::ALL {
        tokio::spawn(pipeline.clone().keep_running(stage));
    }
    tokio::spawn(pipeline.clone().keep_checking_for_silence());
    tokio::spawn(pipeline.clone().keep_checking_volumes());
    tokio::spawn(pipeline.clone().keep_looking_for_slow_attacks());
    tokio::spawn(pipeline.clone().keep_reviewing_groups());
    tokio::spawn(pipeline.clone().keep_investigating());
    tokio::spawn(pipeline.clone().keep_repairing_parsers());
    tokio::spawn(pipeline.clone().keep_tables_tidy());
    tokio::spawn(pipeline.clone().run_sweepers());
    axum::serve(listener, router(pipeline)).await?;
    Ok(())
}

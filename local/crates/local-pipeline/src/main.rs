use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use local_pipeline::{
    LocalPipeline, PipelineSettings, log_to_stderr_and_hear_alarms, model_providers, router,
};
use parsers::run_in_sandbox;
use pipeline::{Job, Stage, parser_sandbox};
use sign_in::{AccountName, PageAddress};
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
    /// Where browsers open the page, if they come another way than directly to the port.
    #[arg(long)]
    address: Option<String>,
    /// The Python program that runs the queries. `make setup` installs it.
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

#[derive(Subcommand)]
enum Part {
    /// The process that runs a parser. The pipeline starts it by itself.
    ParserSandbox,
    /// Prints a link with which this person chooses a new password, if nobody can sign in any more. Creates or enables the
    /// account. Stop the pipeline first.
    Rescue { name: String },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments = Arguments::parse();
    match &arguments.part {
        // Before there is a second thread, because only the calling one gives up its rights.
        Some(Part::ParserSandbox) => Ok(run_in_sandbox()?),
        Some(Part::Rescue { name }) => rescue(name.clone(), arguments),
        None => run_pipeline(arguments),
    }
}

#[tokio::main]
async fn run_pipeline(arguments: Arguments) -> Result<(), Box<dyn std::error::Error>> {
    let alarms = log_to_stderr_and_hear_alarms();
    // Only this machine can connect, because the connection is not encrypted and the credential of the senders is public.
    let listener = TcpListener::bind(("127.0.0.1", arguments.port)).await?;
    let address = listener.local_addr()?;
    let pipeline = Arc::new(LocalPipeline::open(settings(arguments, address.port())?).await?);
    pipeline.show_alerts_at(address).await?;
    println!("listening on http://{address}");
    println!("alarms for whoever runs it are at http://{address}/operator");
    if let Some(link) = pipeline.sign_in.first_account_link().await? {
        eprintln!("There is no account yet. Create the first one within a day at {link}");
    }
    tokio::spawn(pipeline.clone().keep_checking_the_limit());
    tokio::spawn(pipeline.clone().keep_testing(address));
    for stage in Stage::all() {
        tokio::spawn(pipeline.clone().keep_running(stage));
    }
    for job in Job::all() {
        tokio::spawn(pipeline.clone().keep_doing(job));
    }
    axum::serve(listener, router(pipeline, alarms)).await?;
    Ok(())
}

#[tokio::main]
async fn rescue(name: String, arguments: Arguments) -> Result<(), Box<dyn std::error::Error>> {
    let name = AccountName::try_from(name)?;
    let port = arguments.port;
    let pipeline = LocalPipeline::open(settings(arguments, port)?).await?;
    let link = pipeline.rescue(&name).await?;
    println!("Start the pipeline again, and open this within a day: {link}");
    Ok(())
}

fn settings(
    arguments: Arguments,
    port: u16,
) -> Result<PipelineSettings, Box<dyn std::error::Error>> {
    let address = arguments.address;
    let address = address.unwrap_or_else(|| format!("http://127.0.0.1:{port}"));
    Ok(PipelineSettings {
        data: arguments.data,
        page: PageAddress::new(&address)?,
        storage_worker: arguments.storage_worker,
        programs: arguments.programs,
        // Still this very program after somebody built a newer one.
        parser_sandbox: parser_sandbox("/proc/self/exe".into()),
        model_providers: model_providers(),
        batch_interval: Duration::from_millis(arguments.batch_interval_ms),
        wait_for_more: Duration::from_millis(arguments.wait_for_more_ms),
    })
}

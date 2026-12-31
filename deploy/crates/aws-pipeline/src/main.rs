use std::error::Error;
use std::net::SocketAddr;
use std::sync::Arc;

use aws_pipeline::{AwsPipeline, AwsSettings, Places, new_source, receive};
use clap::{Parser, Subcommand};
use decision_programs::check_host;
use parsers::run_in_sandbox;
use pipeline::{Job, PROGRAM_TIME_LIMIT, Stage};
use siem_contracts::{NonEmptyText, SourceId};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

#[derive(Parser)]
struct Arguments {
    #[command(subcommand)]
    part: Part,
}

#[derive(Subcommand)]
enum Part {
    /// Runs stages and jobs until the process ends. Without a choice it runs all of them.
    Run {
        #[command(flatten)]
        settings: Box<AwsSettings>,
        /// Takes its work from a queue. Can be repeated.
        #[arg(long = "stage")]
        stages: Vec<Stage>,
        /// Runs by the clock. Can be repeated.
        #[arg(long = "job")]
        jobs: Vec<Job>,
    },
    /// Takes logs over HTTP until the process ends. Needs a load balancer before it that speaks HTTPS.
    Receive {
        #[command(flatten)]
        places: Places,
        /// Such as `0.0.0.0:8080`. Port 0 picks a free one.
        #[arg(long, env = "SIEM_LISTEN")]
        listen: SocketAddr,
    },
    /// Lets a new sender in and prints its credential, once. A new installation also gets the parsers that come with it.
    AddSource {
        #[command(flatten)]
        places: Places,
        /// Such as `cloudtrail`. The sender posts to `/v1/logs/<ID>`.
        source_id: SourceId,
        /// For people.
        name: NonEmptyText,
    },
    /// The process that runs a parser. The pipeline starts it by itself.
    ParserSandbox,
}

fn main() -> Result<(), Box<dyn Error>> {
    match Arguments::parse().part {
        // Before there is a second thread, because only the calling one gives up its rights.
        Part::ParserSandbox => Ok(run_in_sandbox()?),
        Part::AddSource {
            places,
            source_id,
            name,
        } => add(&places, source_id, name),
        Part::Receive { places, listen } => receive_at(&places, listen),
        Part::Run {
            settings,
            stages,
            jobs,
        } if stages.is_empty() && jobs.is_empty() => run(&settings, &Stage::ALL, &Job::ALL),
        Part::Run {
            settings,
            stages,
            jobs,
        } => run(&settings, &stages, &jobs),
    }
}

#[tokio::main]
async fn add(
    places: &Places,
    source_id: SourceId,
    name: NonEmptyText,
) -> Result<(), Box<dyn Error>> {
    let config = aws_config::load_from_env().await;
    println!("{}", new_source(places, &config, source_id, name).await?);
    Ok(())
}

fn log_to_stderr() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();
}

#[tokio::main]
async fn receive_at(places: &Places, address: SocketAddr) -> Result<(), Box<dyn Error>> {
    log_to_stderr();
    let endpoint = places.endpoint(&aws_config::load_from_env().await).await?;
    let listener = TcpListener::bind(address).await?;
    println!("listening on http://{}", listener.local_addr()?);
    Ok(receive(listener, endpoint).await?)
}

#[tokio::main]
async fn run(settings: &AwsSettings, stages: &[Stage], jobs: &[Job]) -> Result<(), Box<dyn Error>> {
    log_to_stderr();
    let host = check_host(&settings.programs, PROGRAM_TIME_LIMIT).await?;
    tracing::info!(?host, "the proved programs answer correctly on this host");
    let config = aws_config::load_from_env().await;
    let pipeline = AwsPipeline::open(settings, &config, "/proc/self/exe".into()).await?;
    let pipeline = Arc::new(pipeline);
    let mut running = JoinSet::new();
    for stage in stages {
        running.spawn(pipeline.clone().keep_running(*stage));
    }
    for job in jobs {
        running.spawn(pipeline.clone().keep_doing(*job));
    }
    // None of them returns, so this one panicked. A new process is better than one that does only a part.
    if let Some(ended) = running.join_next().await {
        ended?;
    }
    Ok(())
}

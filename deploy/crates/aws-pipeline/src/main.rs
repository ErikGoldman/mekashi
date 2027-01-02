use std::error::Error;
use std::net::SocketAddr;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;

use aws_pipeline::{
    AwsPipeline, AwsSettings, Places, ScaleSettings, SecretPlace, Stopping, WatchSettings,
    new_source, receive, scale, watch,
};
use clap::builder::{PossibleValuesParser, TypedValueParser};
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
    /// Runs stages and jobs until the process is asked to stop. Without a choice it runs all of them.
    Run {
        #[command(flatten)]
        settings: Box<AwsSettings>,
        /// Takes its work from a queue. Can be repeated.
        #[arg(long = "stage", value_parser = one_of(Stage::all(), Stage::name))]
        stages: Vec<Stage>,
        /// Runs by the clock. Can be repeated.
        #[arg(long = "job", value_parser = one_of(Job::all(), Job::name))]
        jobs: Vec<Job>,
    },
    /// Does jobs once and ends, for a schedule. It fails if one of them does.
    Do {
        #[command(flatten)]
        settings: Box<AwsSettings>,
        /// Can be repeated.
        #[arg(long = "job", required = true, value_parser = one_of(Job::all(), Job::name))]
        jobs: Vec<Job>,
    },
    /// Takes logs over HTTP until the process is asked to stop. Needs a load balancer before it that speaks HTTPS.
    Receive {
        #[command(flatten)]
        places: Places,
        /// Such as `0.0.0.0:8080`. Port 0 picks a free one.
        #[arg(long, env = "SIEM_LISTEN")]
        listen: SocketAddr,
    },
    /// Starts and stops copies of the other programs, as their work needs, until the process is asked to stop.
    Scale {
        #[command(flatten)]
        settings: Box<ScaleSettings>,
    },
    /// Sends a log to the system itself once a minute, as any sender would, and prints how long it takes, until the process is
    /// asked to stop.
    Watch {
        #[command(flatten)]
        settings: WatchSettings,
    },
    /// Lets a new sender in and prints its credential, once. A new installation also gets the parsers that come with it.
    AddSource {
        #[command(flatten)]
        places: Places,
        #[command(flatten)]
        secrets: SecretPlace,
        /// Such as `cloudtrail`. The sender posts to `/v1/logs/<ID>`.
        source_id: SourceId,
        /// For people.
        name: NonEmptyText,
    },
    /// The process that runs a parser. The pipeline starts it by itself.
    ParserSandbox,
}

/// So that the help lists them.
fn one_of<T: Copy + FromStr + Send + Sync + 'static>(
    all: Vec<T>,
    name: fn(T) -> String,
) -> impl TypedValueParser<Value = T>
where
    T::Err: Into<Box<dyn Error + Send + Sync>>,
{
    let names = PossibleValuesParser::new(all.into_iter().map(name));
    names.try_map(|name| name.parse())
}

fn main() -> Result<(), Box<dyn Error>> {
    match Arguments::parse().part {
        // Before there is a second thread, because only the calling one gives up its rights.
        Part::ParserSandbox => Ok(run_in_sandbox()?),
        Part::AddSource {
            places,
            secrets,
            source_id,
            name,
        } => add(&places, &secrets, source_id, name),
        Part::Receive { places, listen } => receive_at(&places, listen),
        Part::Run {
            settings,
            stages,
            jobs,
        } if stages.is_empty() && jobs.is_empty() => run(&settings, &Stage::all(), &Job::all()),
        Part::Run {
            settings,
            stages,
            jobs,
        } => run(&settings, &stages, &jobs),
        Part::Scale { settings } => keep_scaling(*settings),
        Part::Watch { settings } => keep_watching(settings),
        Part::Do { settings, jobs } => do_once(&settings, jobs),
    }
}

#[tokio::main]
async fn add(
    places: &Places,
    secrets: &SecretPlace,
    source_id: SourceId,
    name: NonEmptyText,
) -> Result<(), Box<dyn Error>> {
    let config = aws_config::load_from_env().await;
    let secrets = secrets.open(&config);
    let credential = new_source(places, &secrets, &config, source_id, name).await?;
    println!("{credential}");
    Ok(())
}

/// CloudWatch keeps it, and tells the operators of each `alarm: ` in it. See `monitoring.tf`.
fn log_to_stderr() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();
}

#[tokio::main]
async fn receive_at(places: &Places, address: SocketAddr) -> Result<(), Box<dyn Error>> {
    log_to_stderr();
    let stopping = Stopping::when_asked()?;
    let endpoint = places.endpoint(&aws_config::load_from_env().await).await?;
    let listener = TcpListener::bind(address).await?;
    println!("listening on http://{}", listener.local_addr()?);
    Ok(receive(listener, endpoint, stopping).await?)
}

#[tokio::main]
async fn run(settings: &AwsSettings, stages: &[Stage], jobs: &[Job]) -> Result<(), Box<dyn Error>> {
    log_to_stderr();
    let stopping = Stopping::when_asked()?;
    let pipeline = open(settings).await?;
    let mut running = JoinSet::new();
    for stage in stages {
        running.spawn(pipeline.clone().keep_running(*stage, stopping.clone()));
    }
    for job in jobs {
        running.spawn(pipeline.clone().keep_doing(*job, stopping.clone()));
    }
    // If one panics, a new process is better than one that does only a part.
    while let Some(ended) = running.join_next().await {
        ended?;
    }
    Ok(())
}

#[tokio::main]
async fn do_once(settings: &AwsSettings, jobs: Vec<Job>) -> Result<(), Box<dyn Error>> {
    log_to_stderr();
    let stopping = Stopping::when_asked()?;
    let pipeline = open(settings).await?;
    let mut failed = Vec::new();
    for job in jobs {
        if !pipeline.do_once(job, stopping.clone()).await {
            failed.push(job);
        }
    }
    match failed.is_empty() {
        true => Ok(()),
        false => Err(format!("these jobs failed: {failed:?}").into()),
    }
}

#[tokio::main]
async fn keep_scaling(settings: ScaleSettings) -> Result<(), Box<dyn Error>> {
    log_to_stderr();
    let stopping = Stopping::when_asked()?;
    check_this_host(&settings.programs).await?;
    let config = aws_config::load_from_env().await;
    Ok(scale(settings, &config, stopping).await?)
}

#[tokio::main]
async fn keep_watching(settings: WatchSettings) -> Result<(), Box<dyn Error>> {
    log_to_stderr();
    let stopping = Stopping::when_asked()?;
    watch(settings, &aws_config::load_from_env().await, stopping).await;
    Ok(())
}

async fn check_this_host(programs: &Path) -> Result<(), Box<dyn Error>> {
    let host = check_host(programs, PROGRAM_TIME_LIMIT).await?;
    tracing::info!(?host, "the proved programs answer correctly on this host");
    Ok(())
}

async fn open(settings: &AwsSettings) -> Result<Arc<AwsPipeline>, Box<dyn Error>> {
    check_this_host(&settings.programs).await?;
    let config = aws_config::load_from_env().await;
    let pipeline = AwsPipeline::open(settings, &config, "/proc/self/exe".into()).await?;
    Ok(Arc::new(pipeline))
}

//! Gives the stages of the pipeline what they need on AWS.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use aws_adapters::{DynamoKv, QueueSettings, S3BlobStore, SecretsManager, SqsQueue, tables_in};
use aws_config::SdkConfig;
use budget::CostRecorder;
use decision_programs::ProgramClient;
use detect::{NotedGaps, QueriedEvents, starter_rules};
use ingest::{Endpoint, UploadMemory};
use pipeline::{
    Job, Jobs, PROGRAM_TIME_LIMIT, PaidChanges, Programs, Queues, STORAGE_TIME_LIMIT, Seams, Stage,
    WEBHOOK_TIME_LIMIT, iceberg_tables, model_providers, parser_sandbox,
};
use siem_contracts::interfaces::Queue;
use siem_contracts::progress::Progress;
use siem_contracts::{Microusd, Result, SystemClock};
use storage::{
    DuckDbEngine, LARGE_SEARCH_BYTES, RowWriter, SEARCH_TASK_BYTES, SharedSearches, StoragePlace,
    TableTurns, WorkerSettings,
};
use webhooks::HttpWebhooks;

mod new_source;
mod receive;
mod scale;
mod stopping;
mod watch;

pub use new_source::new_source;
pub use receive::receive;
pub use scale::{ScaleSettings, scale};
pub use stopping::Stopping;
pub use watch::{WatchSettings, watch};

const WAIT_FOR_MORE: Duration = Duration::from_secs(10);
const PAUSE_AFTER_AN_ERROR: Duration = Duration::from_secs(2);
const MAX_TRIES_OF_A_JOB: usize = 5;
const PAUSE_BEFORE_ANOTHER_TRY: Duration = Duration::from_secs(30);

/// Where the data is. Each can also be an environment variable, because a container gets its settings from there.
#[derive(Clone, Debug, clap::Args)]
pub struct Places {
    /// Holds the raw files and the tables.
    #[arg(long, env = "SIEM_BUCKET")]
    pub bucket: String,
    /// The DynamoDB table.
    #[arg(long, env = "SIEM_TABLE")]
    pub table: String,
    /// Stands before the name of each queue, such as `siem_` in `siem_parsed` and `siem_parsed_dead`.
    #[arg(long, env = "SIEM_QUEUE_PREFIX")]
    pub queue_prefix: String,
}

/// Where the secrets are, as an environment variable too.
#[derive(Clone, Debug, clap::Args)]
pub struct SecretPlace {
    /// Stands before the name of each secret, such as `siem/`.
    #[arg(long, env = "SIEM_SECRET_PREFIX")]
    pub secret_prefix: String,
}

impl SecretPlace {
    pub fn open(&self, config: &SdkConfig) -> SecretsManager {
        SecretsManager {
            client: aws_sdk_secretsmanager::Client::new(config),
            prefix: self.secret_prefix.clone(),
        }
    }
}

/// What the stages and the jobs need.
#[derive(Clone, Debug, clap::Args)]
pub struct AwsSettings {
    #[command(flatten)]
    pub places: Places,
    #[command(flatten)]
    pub secrets: SecretPlace,
    /// The Python program that runs the queries.
    #[arg(long, env = "SIEM_STORAGE_WORKER")]
    pub storage_worker: PathBuf,
    /// The folder with the programs of the core.
    #[arg(long, env = "SIEM_PROGRAMS")]
    pub programs: PathBuf,
    /// The DynamoDB table with the running counts of the detector.
    #[arg(long, env = "SIEM_COUNTS_TABLE")]
    pub counts_table: String,
    /// What a million changes of the counts cost, in millionths of a dollar.
    #[arg(long, env = "SIEM_MICROUSD_PER_MILLION_COUNTS")]
    pub microusd_per_million_counts: u64,
}

pub struct AwsPipeline {
    pub seams: Seams,
    queues: Queues<Arc<SqsQueue>>,
    jobs: Jobs,
}

impl AwsPipeline {
    /// `sandbox_program` is a program that can run parsers, usually the caller itself.
    pub async fn open(
        settings: &AwsSettings,
        config: &SdkConfig,
        sandbox_program: PathBuf,
    ) -> Result<Self> {
        let places = &settings.places;
        let queues = find_queues(places, config).await?;
        let blobs = Arc::new(places.blobs(config));
        let place = tables_in(config, &places.bucket);
        let clock = Arc::new(SystemClock);
        let rows = RowWriter {
            files: place.files.clone(),
            clock: clock.clone(),
        };
        let tables = Arc::new(iceberg_tables(place, &settings.programs));
        let worker = WorkerSettings {
            program: settings.storage_worker.clone(),
            place: StoragePlace::Aws,
            time_limit: STORAGE_TIME_LIMIT,
        };
        let route = ProgramClient::of_decision(&settings.programs, PROGRAM_TIME_LIMIT);
        let query_engine = Arc::new(DuckDbEngine::new(
            worker,
            tables.clone(),
            Arc::new(route),
            SharedSearches {
                tasks: queues.search_tasks.clone(),
                clock: clock.clone(),
                least_bytes: LARGE_SEARCH_BYTES,
                task_bytes: SEARCH_TASK_BYTES,
            },
        ));
        let stored = Arc::new(QueriedEvents {
            engine: query_engine.clone(),
            max_cost: Microusd::from(0),
        });
        let counts = Arc::new(PaidChanges::new(
            Arc::new(DynamoKv {
                client: aws_sdk_dynamodb::Client::new(config),
                table: settings.counts_table.clone(),
                clock: clock.clone(),
            }),
            Arc::new(CostRecorder {
                costs: queues.costs.clone(),
                clock: clock.clone(),
            }),
            settings.microusd_per_million_counts,
        ));
        let kv = Arc::new(places.kv(config));
        let seams = Seams {
            kv: kv.clone(),
            counts: counts.clone(),
            group_notes: counts,
            blobs,
            clock: clock.clone(),
            tables: tables.clone(),
            rows,
            table_turns: TableTurns::default(),
            events: stored.clone(),
            weak_signals: stored.clone(),
            volumes: stored,
            gaps: Arc::new(NotedGaps::new(kv.clone(), clock)),
            queries: query_engine.clone(),
            queues: queues.map(|_, queue| queue.clone() as Arc<dyn Queue>),
            secrets: Arc::new(settings.secrets.open(config)),
            webhooks: Arc::new(HttpWebhooks::new(WEBHOOK_TIME_LIMIT)),
            model_providers: model_providers(),
            programs: Programs::in_folder(&settings.programs),
            sandbox: parser_sandbox(sandbox_program),
            starter_rules: starter_rules(),
            wait_for_more: WAIT_FOR_MORE,
        };
        Ok(Self {
            jobs: Jobs::new(&seams, tables, query_engine),
            seams,
            queues,
        })
    }

    /// Delivers from the queue of the stage. A batch that has begun is finished before it stops.
    pub async fn keep_running(self: Arc<Self>, stage: Stage, mut stopping: Stopping) {
        let handler = stage.start(&self.seams);
        let queue = stage.input(&self.queues);
        while !stopping.is_wanted() {
            // Waits at the queue if that is empty.
            if let Err(error) = queue.deliver(&*handler, stage.max_batch()).await {
                tracing::error!(%error, ?stage, "a batch was not delivered");
                stopping.sleep(PAUSE_AFTER_AN_ERROR).await;
            }
        }
    }

    /// A run that has begun is finished before it stops.
    pub async fn keep_doing(self: Arc<Self>, job: Job, mut stopping: Stopping) {
        while !stopping.is_wanted() {
            let wait = self.jobs.run(job).await;
            stopping.sleep(wait).await;
        }
    }

    /// Whether it worked in the end. The schedule starts it again only at the next full interval, which can be a day.
    pub async fn do_once(&self, job: Job, mut stopping: Stopping) -> bool {
        if !job.goes_on_at_the_limit() && self.is_limit_reached().await {
            tracing::warn!(?job, "not done, because the spending limit is reached");
            return true;
        }
        for tries in 1..=MAX_TRIES_OF_A_JOB {
            if self.jobs.run_once(job).await {
                return true;
            }
            if stopping.is_wanted() || tries == MAX_TRIES_OF_A_JOB {
                break;
            }
            stopping.sleep(PAUSE_BEFORE_ANOTHER_TRY).await;
        }
        false
    }

    /// If nobody knows, the work goes on.
    async fn is_limit_reached(&self) -> bool {
        match self.seams.spending_limit().status().await {
            Ok(limit) => limit.is_reached,
            Err(error) => {
                tracing::error!(%error, "the spending limit was not checked");
                false
            }
        }
    }
}

impl Places {
    fn kv(&self, config: &SdkConfig) -> DynamoKv {
        DynamoKv {
            client: aws_sdk_dynamodb::Client::new(config),
            table: self.table.clone(),
            clock: Arc::new(SystemClock),
        }
    }

    fn blobs(&self, config: &SdkConfig) -> S3BlobStore {
        S3BlobStore::new(config, &self.bucket)
    }

    async fn queue(&self, config: &SdkConfig, name: &str) -> Result<SqsQueue> {
        let client = aws_sdk_sqs::Client::new(config);
        let full_name = format!("{}{name}", self.queue_prefix);
        SqsQueue::find(client, &full_name, QueueSettings::default()).await
    }

    /// Opens only what the endpoint uses, so that whoever faces the internet needs no other rights.
    pub async fn endpoint(&self, config: &SdkConfig) -> Result<Endpoint> {
        let names = Queues::new(str::to_owned);
        let (kv, clock) = (Arc::new(self.kv(config)), Arc::new(SystemClock));
        Ok(Endpoint {
            progress: Progress::new(kv.clone(), clock.clone()),
            kv,
            blobs: Arc::new(self.blobs(config)),
            queue: Arc::new(self.queue(config, &names.accepted).await?),
            clock,
            memory: UploadMemory::default(),
        })
    }
}

async fn find_queues(places: &Places, config: &SdkConfig) -> Result<Queues<Arc<SqsQueue>>> {
    let mut found = BTreeMap::new();
    for name in Queues::new(str::to_owned).all() {
        found.insert(name.clone(), Arc::new(places.queue(config, name).await?));
    }
    Ok(Queues::new(|name| found[name].clone()))
}

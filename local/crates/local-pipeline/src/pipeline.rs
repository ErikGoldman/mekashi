use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ingest::{Endpoint, InboxSweeper, RawSweeper};
use local_adapters::{
    LocalBlobStore, LocalDatabase, LocalKv, LocalQueue, QueueSettings, SystemClock,
};
use parsers::install_starter_parsers;
use siem_contracts::identity::sha256;
use siem_contracts::interfaces::{Handler, Kv, KvKey, Queue};
use siem_contracts::{
    ErrorKind, InterfaceError, NonEmptyText, Result, SchemaVersion, Source, SourceId, SourceScope,
    kv_keys,
};
use storage::{DuckDbEngine, StorageWorker, WorkerSettings};

use crate::seams::{Programs, Queues, Seams};
use crate::stage::LocalStage;

/// Works for every local source. It protects nothing, because the server accepts only connections
/// from this machine.
pub const LOCAL_CREDENTIAL: &str = "local-only";

const LOCAL_SOURCES: [(&str, &str); 3] = [
    ("cloudtrail", "AWS CloudTrail"),
    ("google_workspace", "Google Workspace"),
    ("syslog", "Syslog"),
];
const GROUP_FIELDS: &str = include_str!("../../../../contracts/fixtures/golden/group_fields.json");
const STORAGE_TIME_LIMIT: Duration = Duration::from_secs(60);
const SWEEP_INTERVAL: Duration = Duration::from_secs(60 * 60);

pub struct PipelineSettings {
    pub data: PathBuf,
    pub batch_interval: Duration,
    /// The Python program that reads and writes the tables.
    pub storage_worker: PathBuf,
    /// The programs of the core, as Bazel built them.
    pub programs: PathBuf,
}

pub struct LocalPipeline {
    pub endpoint: Arc<Endpoint>,
    pub kv: Arc<LocalKv>,
    pub blobs: Arc<LocalBlobStore>,
    pub queues: Queues<Arc<LocalQueue>>,
    pub query_engine: DuckDbEngine,
    stages: Vec<(LocalStage, Box<dyn Handler>)>,
    is_paused: AtomicBool,
    batch_interval: Duration,
    raw_sweeper: RawSweeper,
    inbox_sweeper: InboxSweeper,
}

impl LocalPipeline {
    /// Only one process may use the data folder.
    pub async fn open(settings: PipelineSettings) -> Result<Self> {
        fs::create_dir_all(&settings.data).map_err(|error| {
            let message = format!("{}: {error}", settings.data.display());
            InterfaceError::new(ErrorKind::Permanent, message)
        })?;
        let clock = Arc::new(SystemClock);
        let database = LocalDatabase::open(&settings.data.join("local.db"), clock.clone())?;
        let blob_folder = settings.data.join("blobs");
        let blobs = Arc::new(LocalBlobStore::open(&blob_folder)?);
        let kv = Arc::new(LocalKv {
            database: database.clone(),
        });
        let queues = Queues::new(|name| {
            Arc::new(LocalQueue {
                database: database.clone(),
                name: name.to_owned(),
                settings: QueueSettings::default(),
            })
        });
        install_local_settings(&*kv).await?;
        for queue in queues.all() {
            queue.release_leases().await?;
        }
        let worker = WorkerSettings {
            program: settings.storage_worker,
            catalog: settings.data.join("iceberg"),
            blobs: blob_folder,
            time_limit: STORAGE_TIME_LIMIT,
        };
        let seams = Seams {
            kv: kv.clone(),
            blobs: blobs.clone(),
            clock,
            tables: Arc::new(StorageWorker::new(worker.clone())),
            queues: queues.map(|_, queue| queue.clone() as Arc<dyn Queue>),
            programs: Programs::with_stand_ins(&settings.programs),
        };
        Ok(Self {
            endpoint: Arc::new(seams.endpoint()),
            stages: LocalStage::ALL
                .map(|stage| (stage, stage.start(&seams)))
                .into(),
            raw_sweeper: seams.raw_sweeper(),
            inbox_sweeper: seams.inbox_sweeper(),
            query_engine: DuckDbEngine::new(worker),
            kv,
            blobs,
            queues,
            is_paused: AtomicBool::new(false),
            batch_interval: settings.batch_interval,
        })
    }

    pub async fn keep_running(self: Arc<Self>, stage: LocalStage) {
        loop {
            let delivered = match self.is_paused() {
                true => 0,
                false => self.run_once(stage).await.unwrap_or_else(|error| {
                    tracing::error!(%error, ?stage, "a batch was not delivered");
                    0
                }),
            };
            if delivered < stage.max_batch() {
                tokio::time::sleep(self.batch_interval).await;
            }
        }
    }

    /// Returns how many messages were in the batch.
    pub async fn run_once(&self, stage: LocalStage) -> Result<usize> {
        let (_, handler) = self
            .stages
            .iter()
            .find(|(started, _)| *started == stage)
            .expect("every stage is started");
        let queue = stage.input(&self.queues);
        queue.deliver(&**handler, stage.max_batch()).await
    }

    /// Moves everything on by one stage at most, so that a person can follow it.
    pub async fn step(&self) -> Result<usize> {
        let mut delivered = 0;
        for stage in LocalStage::ALL.into_iter().rev() {
            delivered += self.run_once(stage).await?;
        }
        Ok(delivered)
    }

    pub async fn run_sweepers(self: Arc<Self>) {
        loop {
            for (name, report) in [
                ("raw", self.raw_sweeper.sweep().await),
                ("inbox", self.inbox_sweeper.sweep().await),
            ] {
                match report {
                    Ok(report) => tracing::info!(name, ?report, "swept"),
                    Err(error) => tracing::error!(name, %error, "a sweep failed"),
                }
            }
            tokio::time::sleep(SWEEP_INTERVAL).await;
        }
    }

    pub fn is_paused(&self) -> bool {
        self.is_paused.load(Ordering::Relaxed)
    }

    pub fn pause(&self, pause: bool) {
        self.is_paused.store(pause, Ordering::Relaxed);
    }
}

/// Gives a new installation its sources, their parsers and the group fields.
pub async fn install_local_settings(kv: &dyn Kv) -> Result<()> {
    create_sources(kv).await?;
    create_group_fields(kv).await?;
    install_starter_parsers(kv).await
}

async fn create_sources(kv: &dyn Kv) -> Result<()> {
    for (source_id, name) in LOCAL_SOURCES {
        let source = Source {
            schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
            source_id: SourceId::try_from(source_id).expect("a valid source ID"),
            name: NonEmptyText::try_from(name).expect("it is not empty"),
            enabled: true,
            credential_digests: vec![sha256(LOCAL_CREDENTIAL.as_bytes())],
        };
        let value = serde_json::to_string(&source).expect("a source is valid JSON");
        create(kv, &kv_keys::source(&source.source_id), &value).await?;
    }
    Ok(())
}

async fn create_group_fields(kv: &dyn Kv) -> Result<()> {
    create(
        kv,
        &kv_keys::group_fields(&SourceScope::Global),
        GROUP_FIELDS,
    )
    .await
}

/// Leaves an existing record alone.
async fn create(kv: &dyn Kv, key: &KvKey, value: &str) -> Result<()> {
    match kv.put_if_absent(key, value, None).await {
        Err(error) if error.kind == ErrorKind::Conflict => Ok(()),
        created => created.map(|_| ()),
    }
}

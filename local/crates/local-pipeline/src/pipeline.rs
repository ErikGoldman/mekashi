use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ingest::{Batcher, Endpoint, InboxSweeper, RawSweeper, RawWriter};
use local_adapters::{
    LocalBlobStore, LocalDatabase, LocalKv, LocalQueue, QueueSettings, SystemClock,
};
use parsers::{CompiledParsers, ParseWorker, install_starter_parsers};
use siem_contracts::identity::sha256;
use siem_contracts::interfaces::{Handler, Kv, KvKey};
use siem_contracts::testing::{
    UnverifiedAccounting, UnverifiedDisposition, UnverifiedFraming, UnverifiedInboxCleanup,
    UnverifiedRetention, UnverifiedSplit,
};
use siem_contracts::{
    ErrorKind, InterfaceError, NonEmptyText, Result, SchemaVersion, Source, SourceId, SourceScope,
    kv_keys,
};

/// Works for every local source. It protects nothing, because the server accepts only connections
/// from this machine.
pub const LOCAL_CREDENTIAL: &str = "local-only";

const LOCAL_SOURCES: [(&str, &str); 3] = [
    ("cloudtrail", "AWS CloudTrail"),
    ("google_workspace", "Google Workspace"),
    ("syslog", "Syslog"),
];
const GROUP_FIELDS: &str = include_str!("../../../../contracts/fixtures/golden/group_fields.json");
const SWEEP_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// A stage that takes its work from a queue.
#[derive(Clone, Copy, Debug)]
pub enum LocalStage {
    Batcher,
    ParseWorker,
}

impl LocalStage {
    pub const ALL: [Self; 2] = [Self::Batcher, Self::ParseWorker];

    /// A raw object can hold many records, so the parse worker takes few at a time.
    fn max_batch(self) -> usize {
        match self {
            Self::Batcher => 100,
            Self::ParseWorker => 4,
        }
    }
}

pub struct PipelineSettings {
    pub data: PathBuf,
    pub batch_interval: Duration,
}

pub struct LocalPipeline {
    pub endpoint: Arc<Endpoint>,
    pub kv: Arc<LocalKv>,
    pub blobs: Arc<LocalBlobStore>,
    /// From the endpoint to the batcher.
    pub accepted: Arc<LocalQueue>,
    /// From the batcher to the parse worker.
    pub announced: Arc<LocalQueue>,
    /// The next three go to Storage, which does not exist yet.
    pub parsed: Arc<LocalQueue>,
    pub staged_files: Arc<LocalQueue>,
    pub stats: Arc<LocalQueue>,
    batcher: Batcher,
    parse_worker: ParseWorker,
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
        let blobs = Arc::new(LocalBlobStore::open(&settings.data.join("blobs"))?);
        let kv = Arc::new(LocalKv {
            database: database.clone(),
        });
        let queue = |name: &str| {
            Arc::new(LocalQueue {
                database: database.clone(),
                name: name.to_owned(),
                settings: QueueSettings::default(),
            })
        };
        let (accepted, announced) = (queue("accepted"), queue("parse"));
        let (parsed, staged_files) = (queue("parsed"), queue("staged_files"));
        let stats = queue("stats");
        create_sources(&kv).await?;
        create_group_fields(&kv).await?;
        install_starter_parsers(&*kv).await?;
        accepted.release_leases().await?;
        announced.release_leases().await?;
        Ok(Self {
            endpoint: Arc::new(Endpoint {
                kv: kv.clone(),
                blobs: blobs.clone(),
                queue: accepted.clone(),
                clock: clock.clone(),
            }),
            batcher: Batcher {
                writer: RawWriter {
                    kv: kv.clone(),
                    blobs: blobs.clone(),
                    announcements: announced.clone(),
                    stats: stats.clone(),
                    framing: Arc::new(UnverifiedFraming),
                },
                split: Arc::new(UnverifiedSplit),
                disposition: Arc::new(UnverifiedDisposition),
            },
            parse_worker: ParseWorker {
                kv: kv.clone(),
                blobs: blobs.clone(),
                parsed: parsed.clone(),
                staged_files: staged_files.clone(),
                stats: stats.clone(),
                framing: Arc::new(UnverifiedFraming),
                accounting: Arc::new(UnverifiedAccounting),
                disposition: Arc::new(UnverifiedDisposition),
                compiled: CompiledParsers::default(),
            },
            raw_sweeper: RawSweeper {
                kv: kv.clone(),
                blobs: blobs.clone(),
                clock: clock.clone(),
                retention: Arc::new(UnverifiedRetention),
            },
            inbox_sweeper: InboxSweeper {
                kv: kv.clone(),
                blobs: blobs.clone(),
                clock,
                cleanup: Arc::new(UnverifiedInboxCleanup),
            },
            kv,
            blobs,
            accepted,
            announced,
            parsed,
            staged_files,
            stats,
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
        let (queue, handler): (_, &dyn Handler) = match stage {
            LocalStage::Batcher => (&self.accepted, &self.batcher),
            LocalStage::ParseWorker => (&self.announced, &self.parse_worker),
        };
        queue.deliver(handler, stage.max_batch()).await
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

async fn create_sources(kv: &LocalKv) -> Result<()> {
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

async fn create_group_fields(kv: &LocalKv) -> Result<()> {
    create(
        kv,
        &kv_keys::group_fields(&SourceScope::Global),
        GROUP_FIELDS,
    )
    .await
}

/// Leaves an existing record alone.
async fn create(kv: &LocalKv, key: &KvKey, value: &str) -> Result<()> {
    match kv.put_if_absent(key, value, None).await {
        Err(error) if error.kind == ErrorKind::Conflict => Ok(()),
        created => created.map(|_| ()),
    }
}

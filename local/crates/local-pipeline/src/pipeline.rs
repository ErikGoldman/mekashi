use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ingest::{Batcher, Endpoint, InboxSweeper, RawSweeper, RawWriter};
use local_adapters::{
    LocalBlobStore, LocalDatabase, LocalKv, LocalQueue, QueueSettings, SystemClock,
};
use siem_contracts::identity::sha256;
use siem_contracts::interfaces::Kv;
use siem_contracts::testing::{UnverifiedDisposition, UnverifiedFraming, UnverifiedRetention};
use siem_contracts::{
    ErrorKind, InterfaceError, NonEmptyText, Result, SchemaVersion, Source, SourceId, kv_keys,
};

/// Works for every local source. It protects nothing, because the server accepts only connections
/// from this machine.
pub const LOCAL_CREDENTIAL: &str = "local-only";

const LOCAL_SOURCES: [(&str, &str); 3] = [
    ("cloudtrail", "AWS CloudTrail"),
    ("google_workspace", "Google Workspace"),
    ("syslog", "Syslog"),
];
const MAX_BATCH: usize = 100;
const SWEEP_INTERVAL: Duration = Duration::from_secs(60 * 60);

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
    /// From the batcher to Parsers, which do not exist yet.
    pub announced: Arc<LocalQueue>,
    /// From every stage to Storage, which does not exist yet.
    pub stats: Arc<LocalQueue>,
    batcher: Batcher,
    batcher_is_paused: AtomicBool,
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
        let (accepted, announced, stats) = (queue("accepted"), queue("parse"), queue("stats"));
        create_sources(&kv).await?;
        accepted.release_leases().await?;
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
                disposition: Arc::new(UnverifiedDisposition),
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
            },
            kv,
            blobs,
            accepted,
            announced,
            stats,
            batcher_is_paused: AtomicBool::new(false),
            batch_interval: settings.batch_interval,
        })
    }

    pub async fn run_batcher(self: Arc<Self>) {
        loop {
            let delivered = match self.batcher_is_paused() {
                true => 0,
                false => self.run_one_batch().await.unwrap_or_else(|error| {
                    tracing::error!(%error, "a batch was not delivered");
                    0
                }),
            };
            if delivered < MAX_BATCH {
                tokio::time::sleep(self.batch_interval).await;
            }
        }
    }

    /// Returns how many messages were in the batch.
    pub async fn run_one_batch(&self) -> Result<usize> {
        self.accepted.deliver(&self.batcher, MAX_BATCH).await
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

    pub fn batcher_is_paused(&self) -> bool {
        self.batcher_is_paused.load(Ordering::Relaxed)
    }

    pub fn pause_batcher(&self, pause: bool) {
        self.batcher_is_paused.store(pause, Ordering::Relaxed);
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
        match kv
            .put_if_absent(&kv_keys::source(&source.source_id), &value, None)
            .await
        {
            Err(error) if error.kind == ErrorKind::Conflict => {}
            created => {
                created?;
            }
        }
    }
    Ok(())
}

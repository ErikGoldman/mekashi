use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anthropic_models::AnthropicModels;
use budget::CostRecorder;
use console::{AlertSender, ChannelError};
use decision_programs::ProgramClient;
use detect::{
    CheckReport, QueriedEvents, RuleBook, SilenceChecker, SlowAttackFinder, StoredEvents,
    VolumeChecker, starter_rules,
};
use ingest::{Endpoint, InboxSweeper, RawSweeper, SweepReport};
use investigate::Investigator;
use local_adapters::{
    LocalBlobStore, LocalDatabase, LocalKv, LocalQueue, LocalSecrets, QueueSettings, SystemClock,
};
use model_gateway::{ModelProvider, RegisteredModels};
use parsers::{ParserPromoter, ParserRepairer, Sandbox, install_starter_parsers};
use score::GroupReviewer;
use serde::Deserialize;
use siem_contracts::checked::Bounded;
use siem_contracts::identity::sha256;
use siem_contracts::interfaces::{Clock, Handler, Kv, KvKey, Queue};
use siem_contracts::settings::save_record;
use siem_contracts::{
    Entity, ErrorKind, ExpectedSender, InterfaceError, Microusd, NonEmptyText, RawTtl,
    RawTtlSetting, Result, SchemaVersion, Source, SourceId, SourceScope, kv_keys,
};
use storage::{DuckDbEngine, IndexUpdate, MergeReport, StorageWorker, TableSize, WorkerSettings};
use webhooks::HttpWebhooks;

use crate::alert_channels::install_own_channel;
use crate::pretend_model::{self, PretendModel, install_pretend_model};
use crate::seams::{PROGRAM_TIME_LIMIT, Programs, Queues, Seams};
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
const WEBHOOK_TIME_LIMIT: Duration = Duration::from_secs(5);
/// A model can think for a while before it answers.
const MODEL_TIME_LIMIT: Duration = Duration::from_secs(180);
/// An investigation starts at most this long after its case is due.
const INVESTIGATION_INTERVAL: Duration = Duration::from_secs(5);
const REPAIR_INTERVAL: Duration = Duration::from_secs(5);
const REVIEW_INTERVAL: Duration = Duration::from_secs(5);
/// A query reads a file without the index until then.
const TIDY_INTERVAL: Duration = Duration::from_secs(10);
const SILENCE_INTERVAL: Duration = Duration::from_secs(30);
const VOLUME_INTERVAL: Duration = Duration::from_secs(10 * 60);
/// Its query reads a month of signals.
const SLOW_ATTACK_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
/// After a look that failed, or that a pause prevented.
const SLOW_ATTACK_RETRY: Duration = Duration::from_secs(10 * 60);
const SWEEP_INTERVAL: Duration = Duration::from_secs(60 * 60);

pub struct PipelineSettings {
    pub data: PathBuf,
    pub batch_interval: Duration,
    /// How long a new case waits for more signals before it is investigated.
    pub wait_for_more: Duration,
    /// The Python program that reads and writes the tables.
    pub storage_worker: PathBuf,
    /// The programs of the core, as Bazel built them.
    pub programs: PathBuf,
    pub parser_sandbox: Sandbox,
    /// Whoever runs AI models, by the name that a registered model has for it.
    pub model_providers: BTreeMap<String, Arc<dyn ModelProvider>>,
}

#[derive(Deserialize)]
pub struct WatchRequest {
    source_id: SourceId,
    /// None for the whole source.
    hostname: Option<NonEmptyText>,
    silent_after_minutes: Bounded<1, 525_600>,
    is_retired: bool,
}

pub struct LocalPipeline {
    pub endpoint: Arc<Endpoint>,
    pub cost_recorder: CostRecorder,
    /// For a person who tries a channel. The stage has its own.
    pub alert_sender: AlertSender,
    pub parser_promoter: ParserPromoter,
    pub rule_book: RuleBook,
    /// Those that a new rule is tried on.
    pub events: Arc<dyn StoredEvents>,
    /// For a person who assigns a model. Each stage has its own.
    pub models: RegisteredModels,
    pub kv: Arc<LocalKv>,
    pub secrets: Arc<LocalSecrets>,
    pub blobs: Arc<LocalBlobStore>,
    pub queues: Queues<Arc<LocalQueue>>,
    pub query_engine: Arc<DuckDbEngine>,
    stages: Vec<(LocalStage, Box<dyn Handler>)>,
    is_paused: AtomicBool,
    batch_interval: Duration,
    raw_sweeper: RawSweeper,
    inbox_sweeper: InboxSweeper,
    /// Has a process of its own, so that no commit waits for it.
    housekeeper: StorageWorker,
    silence_checker: SilenceChecker,
    slow_attack_finder: SlowAttackFinder,
    volume_checker: VolumeChecker,
    group_reviewer: GroupReviewer,
    investigator: Investigator,
    parser_repairer: ParserRepairer,
}

/// Changes when a new version cannot read older data. There is no migration for local data.
const DATA_FORMAT: &str = "7";

/// Without this, a stage would fail on an old message or table and drop what it cannot read.
fn check_data_format(data: &Path) -> Result<()> {
    let note = data.join("format");
    let failed = |error: std::io::Error| {
        InterfaceError::new(ErrorKind::Permanent, format!("{}: {error}", note.display()))
    };
    if !data.join("local.db").exists() {
        return fs::write(&note, DATA_FORMAT).map_err(failed);
    }
    if fs::read_to_string(&note).is_ok_and(|format| format == DATA_FORMAT) {
        return Ok(());
    }
    let folder = data.display();
    let message = format!("{folder} is from another version. Move it away, or use --data");
    Err(InterfaceError::new(ErrorKind::Permanent, message))
}

impl LocalPipeline {
    /// Only one process may use the data folder.
    pub async fn open(settings: PipelineSettings) -> Result<Self> {
        fs::create_dir_all(&settings.data).map_err(|error| {
            let message = format!("{}: {error}", settings.data.display());
            InterfaceError::new(ErrorKind::Permanent, message)
        })?;
        check_data_format(&settings.data)?;
        let clock = Arc::new(SystemClock);
        let database = LocalDatabase::open(&settings.data.join("local.db"), clock.clone())?;
        let blob_folder = settings.data.join("blobs");
        let blobs = Arc::new(LocalBlobStore::open(&blob_folder)?);
        let kv = Arc::new(LocalKv {
            database: database.clone(),
        });
        let secrets = Arc::new(LocalSecrets {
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
        install_pretend_model(&*kv, &secrets).await?;
        for queue in queues.all() {
            queue.release_leases().await?;
        }
        let worker = WorkerSettings {
            program: settings.storage_worker,
            catalog: settings.data.join("iceberg"),
            blobs: blob_folder,
            time_limit: STORAGE_TIME_LIMIT,
        };
        let query_engine = Arc::new(DuckDbEngine::new(
            worker.clone(),
            Arc::new(ProgramClient::of_decision(
                &settings.programs,
                PROGRAM_TIME_LIMIT,
            )),
        ));
        let stored = Arc::new(QueriedEvents {
            engine: query_engine.clone(),
            max_cost: Microusd::from(0),
        });
        let seams = Seams {
            kv: kv.clone(),
            blobs: blobs.clone(),
            clock,
            tables: Arc::new(StorageWorker::new(worker.clone())),
            events: stored.clone(),
            arrivals: stored.clone(),
            weak_signals: stored.clone(),
            volumes: stored,
            queries: query_engine.clone(),
            queues: queues.map(|_, queue| queue.clone() as Arc<dyn Queue>),
            secrets: secrets.clone(),
            webhooks: Arc::new(HttpWebhooks::new(WEBHOOK_TIME_LIMIT)),
            model_providers: settings.model_providers,
            programs: Programs::in_folder(&settings.programs),
            sandbox: settings.parser_sandbox,
            starter_rules: starter_rules(),
            wait_for_more: settings.wait_for_more,
        };
        Ok(Self {
            endpoint: Arc::new(seams.endpoint()),
            cost_recorder: seams.cost_recorder(),
            rule_book: seams.rule_book(),
            events: seams.events.clone(),
            alert_sender: seams.alert_sender(),
            parser_promoter: seams.parser_promoter(),
            models: seams.models(),
            stages: LocalStage::ALL
                .map(|stage| (stage, stage.start(&seams)))
                .into(),
            raw_sweeper: seams.raw_sweeper(),
            inbox_sweeper: seams.inbox_sweeper(),
            silence_checker: seams.silence_checker(),
            slow_attack_finder: seams.slow_attack_finder(),
            volume_checker: seams.volume_checker(),
            group_reviewer: seams.group_reviewer(),
            investigator: seams.investigator(),
            parser_repairer: seams.parser_repairer(),
            housekeeper: StorageWorker::new(worker),
            query_engine,
            kv,
            secrets,
            blobs,
            queues,
            is_paused: AtomicBool::new(false),
            batch_interval: settings.batch_interval,
        })
    }

    /// Shows alerts on the page at this address, unless a person has disabled that.
    pub async fn show_alerts_at(&self, page: SocketAddr) -> std::result::Result<(), ChannelError> {
        install_own_channel(&*self.kv, &self.secrets, page).await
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
        self.silence_checker.check().await?;
        self.group_reviewer.review_waiting().await?;
        self.investigator.investigate_waiting().await?;
        self.parser_repairer.repair_waiting().await?;
        Ok(delivered)
    }

    pub async fn update_value_index(&self) -> Result<IndexUpdate> {
        self.housekeeper.update_value_index().await
    }

    pub async fn merge_small_files(&self) -> Result<MergeReport> {
        self.housekeeper.merge_small_files().await
    }

    pub async fn table_sizes(&self) -> Result<Vec<TableSize>> {
        self.housekeeper.table_sizes().await
    }

    /// Merges first, so that the index has the new files soon.
    pub async fn keep_tables_tidy(self: Arc<Self>) {
        loop {
            if !self.is_paused() {
                if let Err(error) = self.merge_small_files().await {
                    tracing::error!(%error, "the small files stay as they are");
                }
                if let Err(error) = self.update_value_index().await {
                    tracing::error!(%error, "the value index stays as it is");
                }
            }
            tokio::time::sleep(TIDY_INTERVAL).await;
        }
    }

    pub async fn keep_checking_for_silence(self: Arc<Self>) {
        loop {
            if !self.is_paused() {
                match self.silence_checker.check().await {
                    Ok(report) => tracing::info!(?report, "checked who is silent"),
                    Err(error) => tracing::error!(%error, "nobody was checked for silence"),
                }
            }
            tokio::time::sleep(SILENCE_INTERVAL).await;
        }
    }

    /// Also when a person does not want to wait.
    pub async fn check_volumes(&self) -> Result<CheckReport> {
        self.volume_checker.check().await
    }

    pub async fn keep_checking_volumes(self: Arc<Self>) {
        loop {
            if !self.is_paused() {
                match self.check_volumes().await {
                    Ok(report) => tracing::info!(?report, "checked how much each source sends"),
                    Err(error) => tracing::error!(%error, "nobody checked how much sources send"),
                }
            }
            tokio::time::sleep(VOLUME_INTERVAL).await;
        }
    }

    /// Also when a person does not want to wait for the daily look.
    pub async fn look_for_slow_attacks(&self) -> Result<CheckReport> {
        self.slow_attack_finder.look().await
    }

    pub async fn keep_looking_for_slow_attacks(self: Arc<Self>) {
        loop {
            let is_done = !self.is_paused()
                && match self.look_for_slow_attacks().await {
                    Ok(report) => {
                        tracing::info!(?report, "looked for slow attacks");
                        report.failed == 0
                    }
                    Err(error) => {
                        tracing::error!(%error, "nobody looked for slow attacks");
                        false
                    }
                };
            let interval = if is_done {
                SLOW_ATTACK_INTERVAL
            } else {
                SLOW_ATTACK_RETRY
            };
            tokio::time::sleep(interval).await;
        }
    }

    pub async fn keep_reviewing_groups(self: Arc<Self>) {
        loop {
            if !self.is_paused()
                && let Err(error) = self.group_reviewer.review_waiting().await
            {
                tracing::error!(%error, "some weak groups were not reviewed");
            }
            tokio::time::sleep(REVIEW_INTERVAL).await;
        }
    }

    pub async fn keep_investigating(self: Arc<Self>) {
        loop {
            if !self.is_paused()
                && let Err(error) = self.investigator.investigate_waiting().await
            {
                tracing::error!(%error, "some cases were not investigated");
            }
            tokio::time::sleep(INVESTIGATION_INTERVAL).await;
        }
    }

    pub async fn keep_repairing_parsers(self: Arc<Self>) {
        loop {
            if !self.is_paused()
                && let Err(error) = self.parser_repairer.repair_waiting().await
            {
                tracing::error!(%error, "some parsers were not repaired");
            }
            tokio::time::sleep(REPAIR_INTERVAL).await;
        }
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

    /// Deletes at once what may be deleted now, so that a person sees what the setting does.
    pub async fn keep_raw_files(&self, raw_ttl: RawTtl) -> Result<SweepReport> {
        let setting = RawTtlSetting {
            schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
            scope: SourceScope::Global,
            raw_ttl,
        };
        save_record(&*self.kv, &kv_keys::raw_ttl(&setting.scope), &setting).await?;
        self.raw_sweeper.sweep().await
    }

    /// Starts, changes or ends the watch over somebody who should send logs. It counts as heard from now.
    pub async fn watch(&self, request: WatchRequest) -> Result<()> {
        let entity = request.hostname.map(|value| Entity {
            type_: "hostname".parse().expect("a valid type"),
            value,
        });
        let sender = ExpectedSender {
            schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
            source_id: request.source_id,
            entity,
            silent_after_minutes: request.silent_after_minutes,
            expected_since: SystemClock.now(),
            is_retired: request.is_retired,
        };
        let key = kv_keys::expected_sender(&sender.source_id, sender.entity.as_ref());
        save_record(&*self.kv, &key, &sender).await
    }

    pub fn is_paused(&self) -> bool {
        self.is_paused.load(Ordering::Relaxed)
    }

    pub fn pause(&self, pause: bool) {
        self.is_paused.store(pause, Ordering::Relaxed);
    }
}

/// Those that `make local` has.
pub fn model_providers() -> BTreeMap<String, Arc<dyn ModelProvider>> {
    let anthropic = AnthropicModels {
        time_limit: MODEL_TIME_LIMIT,
    };
    BTreeMap::from([
        (
            anthropic_models::PROVIDER.to_owned(),
            Arc::new(anthropic) as Arc<dyn ModelProvider>,
        ),
        (pretend_model::PROVIDER.to_owned(), Arc::new(PretendModel)),
    ])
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

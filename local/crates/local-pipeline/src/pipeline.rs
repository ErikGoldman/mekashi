use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use budget::{CostRecorder, SpendingLimit};
use console::{AlertSender, ChannelError};
use decision_programs::ProgramClient;
use detect::{CheckReport, NotedGaps, QueriedEvents, RuleBook, RuleTrials, starter_rules};
use ingest::{Endpoint, SweepPreview, SweepReport};
use local_adapters::{
    LocalBlobStore, LocalDatabase, LocalKv, LocalQueue, LocalSecrets, QueueSettings, tables_in,
};
use log_guide::LogGuide;
use model_gateway::{ModelProvider, RegisteredModels};
use parsers::{ParserPromoter, Sandbox};
use pipeline::{
    Job, Jobs, PROGRAM_TIME_LIMIT, PipelineTester, Programs, Queues, STORAGE_TIME_LIMIT, Seams,
    Stage, TEST_INTERVAL, WEBHOOK_TIME_LIMIT, add_source, iceberg_tables, install_starter_settings,
    install_test_source, new_credential, unless_there,
};
use rule_writer::RuleWriter;
use siem_contracts::SystemClock;
use siem_contracts::interfaces::{Handler, Kv, Queue, Secrets};
use siem_contracts::test_log::TEST_CREDENTIAL;
use siem_contracts::{
    ErrorKind, InterfaceError, Microusd, RawTtlSetting, Result, SettingEditor, SettingName,
    SourceId, SourceScope, TraceId, kv_keys,
};
use sign_in::{AccountName, PageAddress, Person, SignIn, SignInError, SignInServices};
use storage::{
    DuckDbEngine, IcebergTables, LARGE_SEARCH_BYTES, RowWriter, SEARCH_TASK_BYTES, SharedSearches,
    StoragePlace, TableSize, TableTurns, TidyPlan, WorkerSettings,
};
use uuid::Uuid;
use webhooks::HttpWebhooks;

use crate::alert_channels::install_own_channel;
use crate::pretend_model::{self, PretendModel, install_pretend_models};

/// Works for every local source. It protects nothing, because the server accepts only connections
/// from this machine.
pub const LOCAL_CREDENTIAL: &str = "local-only";

const LOCAL_SOURCES: [(&str, &str); 3] = [
    ("cloudtrail", "AWS CloudTrail"),
    ("google_workspace", "Google Workspace"),
    ("syslog", "Syslog"),
];
/// Changes settings when the pipeline starts for the first time.
const OWN_NAME: &str = "the local pipeline";

pub struct PipelineSettings {
    pub data: PathBuf,
    /// Where people open the page.
    pub page: PageAddress,
    pub batch_interval: Duration,
    /// How long a new case waits for more signals before it is investigated.
    pub wait_for_more: Duration,
    /// The Python program that runs the queries.
    pub storage_worker: PathBuf,
    /// The programs of the core, as Bazel built them.
    pub programs: PathBuf,
    pub parser_sandbox: Sandbox,
    /// Whoever runs AI models, by the name that a registered model has for it.
    pub model_providers: BTreeMap<String, Arc<dyn ModelProvider>>,
}

pub struct LocalPipeline {
    pub endpoint: Arc<Endpoint>,
    pub cost_recorder: CostRecorder,
    pub spending_limit: SpendingLimit,
    /// For a person who tries a channel. The stage has its own.
    pub alert_sender: AlertSender,
    pub parser_promoter: ParserPromoter,
    pub rule_book: RuleBook,
    pub rule_trials: RuleTrials,
    pub rule_writer: RuleWriter,
    pub log_guide: LogGuide,
    pub sign_in: Arc<SignIn>,
    /// For a person who assigns a model. Each stage has its own.
    pub models: RegisteredModels,
    pub kv: Arc<LocalKv>,
    pub secrets: Arc<LocalSecrets>,
    pub blobs: Arc<LocalBlobStore>,
    /// The tables have a folder of their own.
    pub rows: RowWriter,
    tables: Arc<IcebergTables>,
    pub queues: Queues<Arc<LocalQueue>>,
    pub query_engine: Arc<DuckDbEngine>,
    stages: Vec<(Stage, Box<dyn Handler>)>,
    is_paused: AtomicBool,
    is_limit_reached: AtomicBool,
    batch_interval: Duration,
    jobs: Jobs,
}

/// Changes when a new version cannot read older data. There is no migration for local data.
const DATA_FORMAT: &str = "14";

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
        let blobs = Arc::new(LocalBlobStore::open(&settings.data.join("blobs"))?);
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
        install_pretend_models(&editor(&*kv, OWN_NAME), &secrets).await?;
        install_test_source(&*kv, &test_credential(&secrets).await?).await?;
        for queue in queues.all() {
            queue.release_leases().await?;
        }
        let place = tables_in(&settings.data.join("iceberg"))?;
        let rows = RowWriter {
            files: place.files.clone(),
            clock: clock.clone(),
        };
        let tables = Arc::new(iceberg_tables(place, &settings.programs));
        let worker = WorkerSettings {
            program: settings.storage_worker,
            place: StoragePlace::Local,
            time_limit: STORAGE_TIME_LIMIT,
        };
        let query_engine = Arc::new(DuckDbEngine::new(
            worker,
            tables.clone(),
            Arc::new(ProgramClient::of_decision(
                &settings.programs,
                PROGRAM_TIME_LIMIT,
            )),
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
        let seams = Seams {
            kv: kv.clone(),
            counts: kv.clone(),
            group_notes: kv.clone(),
            blobs: blobs.clone(),
            clock: clock.clone(),
            tables: tables.clone(),
            rows: rows.clone(),
            table_turns: TableTurns::default(),
            events: stored.clone(),
            weak_signals: stored.clone(),
            volumes: stored,
            gaps: Arc::new(NotedGaps::new(kv.clone(), clock)),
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
        let sign_in = SignInServices {
            kv: kv.clone(),
            clock: seams.clock.clone(),
            secrets: secrets.clone(),
            session_check: Arc::new(ProgramClient::of_decision(
                &settings.programs,
                PROGRAM_TIME_LIMIT,
            )),
            one_time_code: Arc::new(ProgramClient::of_decision(
                &settings.programs,
                PROGRAM_TIME_LIMIT,
            )),
        };
        Ok(Self {
            sign_in: Arc::new(SignIn::new(sign_in, settings.page)),
            endpoint: Arc::new(seams.endpoint()),
            cost_recorder: seams.cost_recorder(),
            spending_limit: seams.spending_limit(),
            rule_book: seams.rule_book(),
            rule_trials: seams.rule_trials(),
            rule_writer: seams.rule_writer(),
            log_guide: seams.log_guide(),
            alert_sender: seams.alert_sender(),
            parser_promoter: seams.parser_promoter(),
            models: seams.models(),
            stages: Stage::all()
                .into_iter()
                .map(|stage| (stage, stage.start(&seams)))
                .collect(),
            jobs: Jobs::new(&seams, tables.clone(), query_engine.clone()),
            tables,
            query_engine,
            kv,
            secrets,
            blobs,
            rows,
            queues,
            is_paused: AtomicBool::new(false),
            is_limit_reached: AtomicBool::new(false),
            batch_interval: settings.batch_interval,
        })
    }

    /// Shows alerts on the page at this address, unless a person has disabled that.
    pub async fn show_alerts_at(&self, page: SocketAddr) -> std::result::Result<(), ChannelError> {
        install_own_channel(&editor(&*self.kv, OWN_NAME), &self.secrets, page).await
    }

    /// Also while a person pauses the pipeline. Senders can send then too, and their logs wait.
    pub async fn keep_testing(self: Arc<Self>, address: SocketAddr) {
        let tester = self.tester(address);
        loop {
            if let Err(error) = tester.test().await {
                tracing::error!(%error, "the pipeline was not tested");
            }
            tokio::time::sleep(TEST_INTERVAL).await;
        }
    }

    pub fn tester(&self, address: SocketAddr) -> PipelineTester {
        PipelineTester {
            kv: self.kv.clone(),
            clock: Arc::new(SystemClock),
            webhooks: Arc::new(HttpWebhooks::new(WEBHOOK_TIME_LIMIT)),
            secrets: self.secrets.clone(),
            address: format!("http://{address}"),
        }
    }

    pub async fn keep_running(self: Arc<Self>, stage: Stage) {
        loop {
            let delivered = match self.may_work(stage.goes_on_at_the_limit()) {
                false => 0,
                true => self.run_once(stage).await.unwrap_or_else(|error| {
                    tracing::error!(%error, ?stage, "a batch was not delivered");
                    0
                }),
            };
            if delivered < stage.max_batch() {
                tokio::time::sleep(self.batch_interval).await;
            }
        }
    }

    /// The stages and the jobs follow what this finds.
    pub async fn keep_checking_the_limit(self: Arc<Self>) {
        loop {
            self.check_the_limit().await;
            tokio::time::sleep(self.batch_interval).await;
        }
    }

    /// If nobody knows, all goes on as before.
    async fn check_the_limit(&self) {
        match self.spending_limit.status().await {
            Ok(limit) => self
                .is_limit_reached
                .store(limit.is_reached, Ordering::Relaxed),
            Err(error) => tracing::error!(%error, "the spending limit was not checked"),
        }
    }

    fn may_work(&self, goes_on_at_the_limit: bool) -> bool {
        !self.is_paused() && self.is_within_the_limit(goes_on_at_the_limit)
    }

    fn is_within_the_limit(&self, goes_on_at_the_limit: bool) -> bool {
        goes_on_at_the_limit || !self.is_limit_reached.load(Ordering::Relaxed)
    }

    /// Returns how many messages were in the batch.
    pub async fn run_once(&self, stage: Stage) -> Result<usize> {
        let (_, handler) = self
            .stages
            .iter()
            .find(|(started, _)| *started == stage)
            .expect("every stage is started");
        let queue = stage.input(&self.queues);
        queue.deliver(&**handler, stage.max_batch()).await
    }

    /// Moves everything on by one stage at most, so that a person can follow it. Also while a person pauses it, but not beyond
    /// the spending limit.
    pub async fn step(&self) -> Result<usize> {
        self.check_the_limit().await;
        let mut delivered = 0;
        for stage in Stage::all().into_iter().rev() {
            if self.is_within_the_limit(stage.goes_on_at_the_limit()) {
                delivered += self.run_once(stage).await?;
            }
        }
        if !self.is_within_the_limit(false) {
            return Ok(delivered);
        }
        self.jobs.silence_checker.check().await?;
        self.jobs.group_reviewer.review_waiting().await?;
        self.jobs.investigator.investigate_waiting().await?;
        self.jobs.parser_repairer.repair_waiting().await?;
        Ok(delivered)
    }

    /// Returns how many of this system itself went on their way to the tables. A new one waits a few seconds first.
    pub async fn send_own_logs(&self) -> Result<u64> {
        self.jobs.own_log_sender.send_waiting().await
    }

    /// Also when a person does not want to wait for the next look at the tables. The stages do what it finds.
    pub async fn plan_tidying(&self) -> Result<TidyPlan> {
        let mut plan = TidyPlan::default();
        for (_, planner) in self.jobs.tidy_planners.iter() {
            plan += planner.plan().await?;
        }
        Ok(plan)
    }

    pub async fn table_sizes(&self) -> Result<Vec<TableSize>> {
        self.tables.table_sizes().await
    }

    pub async fn keep_doing(self: Arc<Self>, job: Job) {
        loop {
            let wait = match self.may_work(job.goes_on_at_the_limit()) {
                false => job.retry_interval(),
                true => self.jobs.run(job).await,
            };
            tokio::time::sleep(wait).await;
        }
    }

    /// Also when a person does not want to wait.
    pub async fn check_volumes(&self) -> Result<CheckReport> {
        self.jobs.volume_checker.check().await
    }

    pub async fn check_lateness(&self) -> Result<CheckReport> {
        self.jobs.lateness_checker.check().await
    }

    /// Also when a person does not want to wait for the daily look.
    pub async fn look_for_slow_attacks(&self) -> Result<CheckReport> {
        self.jobs.slow_attack_finder.look().await
    }

    pub fn editor(&self, person: &Person) -> SettingEditor<'_> {
        person.editor(&*self.kv, &SystemClock)
    }

    /// Returns a link to a new password for somebody who has the files of this pipeline.
    pub async fn rescue(&self, name: &AccountName) -> std::result::Result<String, SignInError> {
        self.sign_in
            .rescue(&editor(&*self.kv, OWN_NAME), name)
            .await
    }

    /// What [`keep_raw_files`](Self::keep_raw_files) would delete.
    pub async fn preview_raw_ttl(&self, setting: &RawTtlSetting) -> Result<SweepPreview> {
        self.jobs.raw_sweeper.preview(setting).await
    }

    /// Deletes at once what may be deleted now, so that a person sees what the setting does.
    pub async fn keep_raw_files(
        &self,
        editor: &SettingEditor<'_>,
        setting: &RawTtlSetting,
    ) -> Result<SweepReport> {
        let key = kv_keys::raw_ttl(&setting.scope);
        editor.save(SettingName::RawTtl, &key, setting).await?;
        self.jobs.raw_sweeper.sweep().await
    }

    /// The source follows the setting for all sources again.
    pub async fn remove_own_raw_ttl(
        &self,
        editor: &SettingEditor<'_>,
        source_id: SourceId,
    ) -> Result<SweepReport> {
        let key = kv_keys::raw_ttl(&SourceScope::Source(source_id));
        editor.remove(SettingName::RawTtl, &key).await?;
        self.jobs.raw_sweeper.sweep().await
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
    let mut providers = pipeline::model_providers();
    providers.insert(pretend_model::PROVIDER.to_owned(), Arc::new(PretendModel));
    providers
}

/// Gives a new installation its sources and what they need.
pub async fn install_local_settings(kv: &dyn Kv) -> Result<()> {
    for (source_id, name) in LOCAL_SOURCES {
        let source_id = source_id.parse().expect("a valid source ID");
        let name = name.parse().expect("it is not empty");
        unless_there(add_source(kv, source_id, name, LOCAL_CREDENTIAL).await)?;
    }
    install_starter_settings(kv).await
}

/// The one that is there already, or a new one.
async fn test_credential(secrets: &LocalSecrets) -> Result<String> {
    match secrets.get(TEST_CREDENTIAL).await {
        Err(error) if error.kind == ErrorKind::NotFound => {
            let credential = new_credential();
            secrets.put(TEST_CREDENTIAL, &credential).await?;
            Ok(credential)
        }
        found => found,
    }
}

fn editor<'a>(kv: &'a dyn Kv, user: &str) -> SettingEditor<'a> {
    SettingEditor {
        kv,
        clock: &SystemClock,
        user: user.parse().expect("it is not empty"),
        trace_id: TraceId::try_from(Uuid::new_v4().simple().to_string()).expect("hex digits"),
    }
}

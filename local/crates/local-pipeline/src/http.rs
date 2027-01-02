mod ingestion;

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use budget::{LimitError, save_budget, save_spending_limit};
use console::{ChannelError, Judgment, give_verdict};
use detect::{
    ImportError, InventoryList, KnownRule, Rule, RuleError, RuleTests, TestResult, Trial,
    TrialError, WatchRequest, import_inventory, read_sigma_rule,
};
use ingest::SweepReport;
use log_guide::{ExampleWish, GuideError, LogType, LogTypeFields};
use model_gateway::AssignmentError;
use parsers::{
    PromotionError, PromotionReport, UnreadableRecord, give_up, parser_acceptances,
    remove_own_parser_acceptance, save_parser_acceptance,
};
use rule_writer::{Answer, RuleWish, WriteError};
use score::{
    GroupingError, common_entities, groupings, mark_as_common, reset_grouping, save_grouping,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use siem_contracts::SystemClock;
use siem_contracts::interfaces::{Budget, Clock};
use siem_contracts::settings::all_records;
use siem_contracts::test_log::{TestState, test_source};
use siem_contracts::{
    BlobPath, BudgetSetting, Entity, EntityTypeScope, ErrorKind, GroupingSetting, Id,
    InterfaceError, Microusd, ModelTask, NonEmptyText, ParserAcceptanceSetting, QueryPage,
    RawTtlSetting, Sha256, SourceId, SourceScope, SpendContext, SpendingLimitSetting, Stage,
    TraceId, kv_keys, setting_changes,
};
use sign_in::{Pages, Person, SignInError, protect};
use storage::TableSize;
use uuid::Uuid;

use crate::alarms::{Alarm, HeardAlarms};
use crate::alert_channels::{
    NewChannel, RECEIVER_PATH, ReceivedAlerts, add_channel, enable_channel, own_credential,
};
use crate::made_up::UsualVolume;
use crate::models::{Assign, NewModel, Permissions, add_model, change_permissions};
use crate::parser_lab::{self, LabError, NewParser, Replay, RollBack};
use crate::search::{
    EventSearch, FoundEvents, SearchError, TrendRequest, ValueSearch, days_of_value, find_events,
    trends,
};
use crate::sign_in_providers::{NewProvider, add_provider};
use crate::{Inspector, LocalPipeline};

const PAGE: &str = include_str!("../ui/index.html");
const OPERATOR_PAGE: &str = include_str!("../ui/operator.html");
const INGESTION_SCRIPT: &str = include_str!("../ui/ingestion.js");
const CHANGES_SHOWN: usize = 50;
/// The files of each source tell of one attack, in this order.
const SAMPLES: [(&str, [&str; 2]); 3] = [
    (
        "cloudtrail",
        [
            include_str!("../../../../contracts/fixtures/golden/cloudtrail/raw/0.json"),
            include_str!("../../../../contracts/fixtures/golden/cloudtrail/raw/1.json"),
        ],
    ),
    (
        "google_workspace",
        [
            include_str!("../../../../contracts/fixtures/golden/google_workspace/raw/0.json"),
            include_str!("../../../../contracts/fixtures/golden/google_workspace/raw/1.json"),
        ],
    ),
    (
        "syslog",
        [
            include_str!("../../../../contracts/fixtures/golden/syslog/raw/0.log"),
            include_str!("../../../../contracts/fixtures/golden/syslog/raw/1.log"),
        ],
    ),
];

struct App {
    pipeline: Arc<LocalPipeline>,
    inspector: Inspector,
    received: ReceivedAlerts,
    alarms: HeardAlarms,
}

/// The intake endpoint that senders use, and beside it the page and what the page needs. Only the first is for others than
/// people who are signed in.
pub fn router(pipeline: Arc<LocalPipeline>, alarms: HeardAlarms) -> Router {
    let endpoint = ingest::router(pipeline.endpoint.clone());
    let app = Arc::new(App {
        inspector: Inspector::new(pipeline.clone()),
        pipeline,
        received: ReceivedAlerts::default(),
        alarms,
    });
    let sign_in = app.pipeline.sign_in.clone();
    // The pipeline posts to it itself, with its own credential.
    let receiver = Router::new()
        .route(RECEIVER_PATH, post(receive_alert))
        .with_state(app.clone());
    let page = Router::new()
        .route("/", get(|| async { Html(PAGE) }))
        .route("/ui/ingestion.js", get(ingestion_script))
        .route("/api/overview", get(overview))
        .route("/api/requests/{message_id}", get(request))
        .route("/api/raw-files/{*path}", get(raw_file))
        .route("/api/signals/{signal_id}", get(signal))
        .route("/api/cases/{case_id}", get(case))
        .route("/api/results/{*path}", get(query_result))
        .route("/api/trends", get(show_trends))
        .route("/api/samples", get(samples))
        .route("/api/watch", post(watch))
        .route("/api/watch/import", post(import_machines))
        .route("/api/raw-ttl", post(set_raw_ttl))
        .route("/api/raw-ttl/reset", post(reset_raw_ttl))
        .merge(ingestion::routes())
        .route("/api/budgets", post(set_budget))
        .route("/api/spending-limit", post(set_spending_limit))
        .route("/api/settings", get(show_settings))
        .route("/api/groupings", post(set_grouping))
        .route("/api/groupings/reset", post(follow_the_default))
        .route("/api/common-entities", post(mark_entity))
        .route("/api/costs", post(make_up_a_cost))
        .route("/api/channels", post(new_channel))
        .route("/api/channels/{channel_id}/enabled", post(set_enabled))
        .route("/api/channels/{channel_id}/try", post(try_channel))
        .route("/api/models", post(new_model))
        .route("/api/models/{name}/permissions", post(set_permissions))
        .route("/api/assignments", post(assign))
        .route("/api/assignments/{task}/restore", post(restore))
        .route("/api/rules", get(show_rules).post(save_rule))
        .route("/api/rules/{rule_id}/on", post(switch_rule))
        // For admins, because each answer costs money.
        .route("/api/rules/write", post(write_rule))
        .route("/api/log-types", get(show_log_types))
        .route("/api/log-types/{source_id}", get(show_fields_of_log_type))
        .route("/api/log-types/example", post(find_example_log))
        .route("/api/parsers/{source_id}", get(show_parsers))
        .route("/api/parsers/{source_id}/promote", post(promote_parser))
        .route("/api/parsers/{source_id}/roll-back", post(roll_back_parser))
        .route("/api/parsers/{source_id}/replay", post(replay))
        .route(
            "/api/parsers/{source_id}/proposals/{fingerprint}/accept",
            post(accept_proposal),
        )
        .route(
            "/api/parsers/{source_id}/proposals/{fingerprint}/reject",
            post(reject_proposal),
        )
        .route("/api/parser-acceptance", post(set_parser_acceptance))
        .route(
            "/api/parser-acceptance/reset",
            post(reset_parser_acceptance),
        )
        .route("/api/given-up-logs", post(give_up_log))
        .route("/api/tables", get(show_tables))
        .route("/api/tables/merge", post(merge_small_files))
        .route("/api/slow-attacks/look", post(look_for_slow_attacks))
        .route("/api/volumes/check", post(check_volumes))
        .route("/api/usual-volumes", post(make_up_a_usual_volume))
        .route("/api/pause", post(pause))
        .route("/api/resume", post(resume))
        .route("/api/step", post(step))
        .with_state(app.clone());
    // Beside verdicts, these only look at something.
    let for_analysts = Router::new()
        .route("/api/cases/{case_id}/verdict", post(judge))
        .route("/api/events/search", post(search_events))
        .route("/api/events/days", post(show_days_of_value))
        .route("/api/raw-ttl/preview", post(preview_raw_ttl))
        .route("/api/rules/try", post(try_rule))
        .route("/api/rules/events", post(show_events_of_log))
        .route("/api/rules/test", post(test_new_rule))
        .route("/api/rules/{rule_id}/test", post(test_known_rule))
        .route("/api/parsers/{source_id}/check", post(check_parser))
        .with_state(app.clone());
    let for_admins = Router::new()
        .route("/api/sign-in-providers", post(new_provider))
        // Whoever runs the system locally is an admin. Nobody else could repair it.
        .route("/operator", get(|| async { Html(OPERATOR_PAGE) }))
        .route("/api/alarms", get(show_alarms))
        .route("/api/test-log", get(show_test))
        .with_state(app);
    let pages = Pages {
        usual: page,
        for_analysts,
        for_admins,
    };
    // The last one also answers for addresses that do not exist.
    receiver.merge(endpoint).merge(protect(pages, sign_in))
}

struct ApiError {
    status: StatusCode,
    message: String,
}

impl From<InterfaceError> for ApiError {
    fn from(error: InterfaceError) -> Self {
        let status = match error.kind {
            ErrorKind::NotFound => StatusCode::NOT_FOUND,
            ErrorKind::Conflict => StatusCode::CONFLICT,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        let message = error.to_string();
        Self { status, message }
    }
}

impl From<ChannelError> for ApiError {
    fn from(error: ChannelError) -> Self {
        match error {
            ChannelError::Interface(error) => error.into(),
            ChannelError::Placeholder(_) => Self::bad_request(&error),
        }
    }
}

impl From<SearchError> for ApiError {
    fn from(error: SearchError) -> Self {
        match error {
            SearchError::Interface(error) => error.into(),
            SearchError::NotAValue(_) => Self::bad_request(&error),
        }
    }
}

impl From<GroupingError> for ApiError {
    fn from(error: GroupingError) -> Self {
        match error {
            GroupingError::Interface(error) => error.into(),
            GroupingError::KeepsTooMany(_) => Self::bad_request(&error),
        }
    }
}

impl From<ImportError> for ApiError {
    fn from(error: ImportError) -> Self {
        match error {
            ImportError::Interface(error) => error.into(),
            _ => Self::bad_request(&error),
        }
    }
}

impl From<AssignmentError> for ApiError {
    fn from(error: AssignmentError) -> Self {
        match error {
            AssignmentError::Interface(error) => error.into(),
            _ => Self::bad_request(&error),
        }
    }
}

impl From<PromotionError> for ApiError {
    fn from(error: PromotionError) -> Self {
        match error {
            PromotionError::Interface(error) => error.into(),
            _ => Self::internal(&error),
        }
    }
}

impl From<LabError> for ApiError {
    fn from(error: LabError) -> Self {
        match error {
            LabError::Promotion(error) => error.into(),
            LabError::Sample(_) => Self::bad_request(&error),
        }
    }
}

impl From<RuleError> for ApiError {
    fn from(error: RuleError) -> Self {
        match error {
            RuleError::Interface(error) => error.into(),
            RuleError::Unknown => {
                InterfaceError::new(ErrorKind::NotFound, error.to_string()).into()
            }
            RuleError::TooManyMatches(_) | RuleError::TestsTooLarge(_) => Self::bad_request(&error),
        }
    }
}

impl From<TrialError> for ApiError {
    fn from(error: TrialError) -> Self {
        match error {
            TrialError::Interface(error) => error.into(),
            TrialError::Program(_) => {
                InterfaceError::new(ErrorKind::Retryable, error.to_string()).into()
            }
            TrialError::NotImported(_) => Self::bad_request(&error),
        }
    }
}

impl From<WriteError> for ApiError {
    fn from(error: WriteError) -> Self {
        match error {
            WriteError::Trial(error) => error.into(),
            _ => Self::bad_request(&error),
        }
    }
}

impl From<GuideError> for ApiError {
    fn from(error: GuideError) -> Self {
        match error {
            GuideError::Interface(error) => error.into(),
            GuideError::Trial(error) => error.into(),
            _ => Self::bad_request(&error),
        }
    }
}

impl From<LimitError> for ApiError {
    fn from(error: LimitError) -> Self {
        match error {
            LimitError::Interface(error) => error.into(),
            LimitError::Program(_) => Self::internal(&error),
        }
    }
}

impl ApiError {
    fn bad_request(error: &impl ToString) -> Self {
        let message = error.to_string();
        Self {
            status: StatusCode::BAD_REQUEST,
            message,
        }
    }

    fn internal(error: &impl ToString) -> Self {
        let message = error.to_string();
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if self.status.is_server_error() {
            tracing::error!(error = self.message, "a request was not answered");
        }
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

type ApiResult = Result<Json<Value>, ApiError>;

async fn overview(State(app): State<Arc<App>>) -> ApiResult {
    let mut overview = app.inspector.overview().await?;
    overview["received_alerts"] = json!(app.received.all());
    Ok(Json(overview))
}

async fn show_alarms(State(app): State<Arc<App>>) -> Json<Vec<Alarm>> {
    Json(app.alarms.all())
}

/// How long logs take, and whether senders can reach the system.
async fn show_test(State(app): State<Arc<App>>) -> ApiResult {
    let state = TestState::read(&*app.pipeline.kv).await?;
    Ok(Json(json!({ "state": state, "now": SystemClock.now() })))
}

async fn request(State(app): State<Arc<App>>, Path(message_id): Path<String>) -> ApiResult {
    Ok(Json(app.inspector.request(&message_id).await?))
}

async fn raw_file(State(app): State<Arc<App>>, Path(path): Path<String>) -> ApiResult {
    let path = BlobPath::try_from(path)
        .map_err(|error| InterfaceError::new(ErrorKind::NotFound, error.to_string()))?;
    Ok(Json(app.inspector.raw_file(&path).await?))
}

async fn signal(State(app): State<Arc<App>>, Path(signal_id): Path<String>) -> ApiResult {
    Ok(Json(app.inspector.signal(&signal_id).await?))
}

async fn case(State(app): State<Arc<App>>, Path(case_id): Path<String>) -> ApiResult {
    Ok(Json(app.inspector.case(&case_id).await?))
}

async fn query_result(State(app): State<Arc<App>>, Path(path): Path<String>) -> ApiResult {
    Ok(Json(app.inspector.query_result(&path).await?))
}

async fn watch(
    State(app): State<Arc<App>>,
    person: Person,
    Json(request): Json<WatchRequest>,
) -> Result<StatusCode, ApiError> {
    detect::watch(&app.pipeline.editor(&person), request).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn import_machines(
    State(app): State<Arc<App>>,
    person: Person,
    Json(list): Json<InventoryList>,
) -> ApiResult {
    let report = import_inventory(&app.pipeline.editor(&person), &list).await?;
    Ok(Json(json!(report)))
}

async fn check_volumes(State(app): State<Arc<App>>) -> ApiResult {
    let report = app.pipeline.check_volumes().await?;
    Ok(Json(
        json!({ "told": report.told, "failed": report.failed }),
    ))
}

async fn look_for_slow_attacks(State(app): State<Arc<App>>) -> ApiResult {
    let report = app.pipeline.look_for_slow_attacks().await?;
    Ok(Json(
        json!({ "told": report.told, "failed": report.failed }),
    ))
}

#[derive(Deserialize)]
struct GivenUpLog {
    source_id: SourceId,
    path: BlobPath,
    record_index: usize,
    promotion_seq: u64,
}

async fn give_up_log(
    State(app): State<Arc<App>>,
    person: Person,
    Json(log): Json<GivenUpLog>,
) -> Result<StatusCode, ApiError> {
    let record = UnreadableRecord {
        source_id: log.source_id,
        path: log.path,
        record_index: log.record_index,
        promotion_seq: log.promotion_seq,
    };
    give_up(&app.pipeline.editor(&person), &record).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn show_tables(State(app): State<Arc<App>>) -> Result<Json<Vec<TableSize>>, ApiError> {
    Ok(Json(app.pipeline.table_sizes().await?))
}

async fn merge_small_files(State(app): State<Arc<App>>) -> ApiResult {
    let plan = app.pipeline.plan_tidying().await?;
    Ok(Json(json!({ "merged": plan.merged })))
}

async fn preview_raw_ttl(
    State(app): State<Arc<App>>,
    Json(setting): Json<RawTtlSetting>,
) -> ApiResult {
    let preview = app.pipeline.preview_raw_ttl(&setting).await?;
    Ok(Json(
        json!({ "files": preview.files, "records": preview.records }),
    ))
}

async fn set_raw_ttl(
    State(app): State<Arc<App>>,
    person: Person,
    Json(setting): Json<RawTtlSetting>,
) -> ApiResult {
    Ok(sweep_result(
        app.pipeline
            .keep_raw_files(&app.pipeline.editor(&person), &setting)
            .await?,
    ))
}

async fn reset_raw_ttl(
    State(app): State<Arc<App>>,
    person: Person,
    Json(source_id): Json<SourceId>,
) -> ApiResult {
    Ok(sweep_result(
        app.pipeline
            .remove_own_raw_ttl(&app.pipeline.editor(&person), source_id)
            .await?,
    ))
}

fn sweep_result(report: SweepReport) -> Json<Value> {
    Json(json!({ "deleted": report.deleted, "failed": report.failed }))
}

async fn set_budget(
    State(app): State<Arc<App>>,
    person: Person,
    Json(setting): Json<BudgetSetting>,
) -> Result<StatusCode, ApiError> {
    save_budget(&app.pipeline.editor(&person), &setting).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn set_spending_limit(
    State(app): State<Arc<App>>,
    person: Person,
    Json(setting): Json<SpendingLimitSetting>,
) -> Result<StatusCode, ApiError> {
    save_spending_limit(&app.pipeline.editor(&person), &setting).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn show_settings(State(app): State<Arc<App>>) -> ApiResult {
    let kv = &*app.pipeline.kv;
    let mut raw_ttls: Vec<RawTtlSetting> = all_records(kv, kv_keys::RAW_TTLS).await?;
    raw_ttls.retain(|setting| setting.scope != SourceScope::Source(test_source()));
    let changes = setting_changes(kv).await?;
    let newest: Vec<_> = changes.iter().rev().take(CHANGES_SHOWN).collect();
    Ok(Json(json!({
        "raw_ttls": raw_ttls,
        "parser_acceptances": parser_acceptances(kv).await?,
        "groupings": groupings(kv).await?,
        "common_entities": common_entities(kv).await?,
        "changes": newest,
    })))
}

async fn set_grouping(
    State(app): State<Arc<App>>,
    person: Person,
    Json(setting): Json<GroupingSetting>,
) -> Result<StatusCode, ApiError> {
    save_grouping(&app.pipeline.editor(&person), &setting).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn follow_the_default(
    State(app): State<Arc<App>>,
    person: Person,
    Json(scope): Json<EntityTypeScope>,
) -> Result<StatusCode, ApiError> {
    reset_grouping(&app.pipeline.editor(&person), &scope).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct MarkedEntity {
    entity: Entity,
    is_common: bool,
}

async fn mark_entity(
    State(app): State<Arc<App>>,
    person: Person,
    Json(marked): Json<MarkedEntity>,
) -> Result<StatusCode, ApiError> {
    mark_as_common(
        &app.pipeline.editor(&person),
        marked.entity,
        marked.is_common,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// So that a person can see what a budget does without paying.
#[derive(Deserialize)]
struct MadeUpCost {
    stage: Stage,
    source_id: Option<SourceId>,
    cost_microusd: Microusd,
}

async fn make_up_a_cost(
    State(app): State<Arc<App>>,
    Json(cost): Json<MadeUpCost>,
) -> Result<StatusCode, ApiError> {
    let context = SpendContext {
        request_id: Id::try_from(Uuid::new_v4().to_string()).expect("hex digits and hyphens"),
        trace_id: TraceId::try_from(Uuid::new_v4().simple().to_string()).expect("hex digits"),
        stage: cost.stage,
        source_id: cost.source_id,
    };
    let recorder = &app.pipeline.cost_recorder;
    recorder
        .record(&context, &cost.cost_microusd.into())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn make_up_a_usual_volume(
    State(app): State<Arc<App>>,
    Json(usual): Json<UsualVolume>,
) -> Result<StatusCode, ApiError> {
    usual
        .send_to(&*app.pipeline.queues.stats, &SystemClock)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn judge(
    State(app): State<Arc<App>>,
    person: Person,
    Path(case_id): Path<Id>,
    Json(judgment): Json<Judgment>,
) -> Result<StatusCode, ApiError> {
    let LocalPipeline { kv, queues, .. } = &*app.pipeline;
    let user = person.name().clone();
    let clock = &SystemClock;
    give_verdict(&**kv, &*queues.verdicts, clock, user, case_id, judgment).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn new_channel(
    State(app): State<Arc<App>>,
    person: Person,
    Json(new): Json<NewChannel>,
) -> ApiResult {
    let pipeline = &app.pipeline;
    let channel_id = add_channel(&pipeline.editor(&person), &pipeline.secrets, new).await?;
    Ok(Json(json!({ "channel_id": channel_id })))
}

async fn set_enabled(
    State(app): State<Arc<App>>,
    person: Person,
    Path(channel_id): Path<Id>,
    Json(enabled): Json<bool>,
) -> Result<StatusCode, ApiError> {
    enable_channel(&app.pipeline.editor(&person), &channel_id, enabled).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn try_channel(
    State(app): State<Arc<App>>,
    Path(channel_id): Path<Id>,
) -> Result<StatusCode, ApiError> {
    app.pipeline.alert_sender.try_channel(&channel_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn new_model(
    State(app): State<Arc<App>>,
    person: Person,
    Json(new): Json<NewModel>,
) -> Result<StatusCode, ApiError> {
    add_model(&app.pipeline.editor(&person), &app.pipeline.secrets, new).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn set_permissions(
    State(app): State<Arc<App>>,
    person: Person,
    Path(name): Path<NonEmptyText>,
    Json(permissions): Json<Permissions>,
) -> Result<StatusCode, ApiError> {
    change_permissions(&app.pipeline.editor(&person), &name, permissions).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn assign(
    State(app): State<Arc<App>>,
    person: Person,
    Json(assign): Json<Assign>,
) -> Result<StatusCode, ApiError> {
    app.pipeline
        .models
        .assign(&app.pipeline.editor(&person), assign.into())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn restore(
    State(app): State<Arc<App>>,
    person: Person,
    Path(task): Path<ModelTask>,
) -> Result<StatusCode, ApiError> {
    app.pipeline
        .models
        .restore(&app.pipeline.editor(&person), task)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn show_parsers(State(app): State<Arc<App>>, Path(source_id): Path<SourceId>) -> ApiResult {
    Ok(Json(parser_lab::show(&*app.pipeline.kv, &source_id).await?))
}

async fn check_parser(
    State(app): State<Arc<App>>,
    Path(source_id): Path<SourceId>,
    Json(new): Json<NewParser>,
) -> ApiResult {
    let promoter = &app.pipeline.parser_promoter;
    Ok(Json(parser_lab::check(promoter, source_id, new).await?))
}

async fn promote_parser(
    State(app): State<Arc<App>>,
    person: Person,
    Path(source_id): Path<SourceId>,
    Json(new): Json<NewParser>,
) -> ApiResult {
    let promoter = &app.pipeline.parser_promoter;
    Ok(Json(
        parser_lab::promote(promoter, source_id, new, person.name()).await?,
    ))
}

async fn roll_back_parser(
    State(app): State<Arc<App>>,
    person: Person,
    Path(source_id): Path<SourceId>,
    Json(request): Json<RollBack>,
) -> ApiResult {
    let promoter = &app.pipeline.parser_promoter;
    Ok(Json(
        parser_lab::roll_back(promoter, &source_id, request, person.name()).await?,
    ))
}

async fn replay(
    State(app): State<Arc<App>>,
    Path(source_id): Path<SourceId>,
    Json(request): Json<Replay>,
) -> ApiResult {
    let promoter = &app.pipeline.parser_promoter;
    Ok(Json(
        parser_lab::replay(promoter, &source_id, request).await?,
    ))
}

async fn accept_proposal(
    State(app): State<Arc<App>>,
    person: Person,
    Path((source_id, fingerprint)): Path<(SourceId, Sha256)>,
) -> Result<Json<PromotionReport>, ApiError> {
    let promoter = &app.pipeline.parser_promoter;
    Ok(Json(
        promoter
            .accept_proposal(&source_id, &fingerprint, person.name())
            .await?,
    ))
}

async fn reject_proposal(
    State(app): State<Arc<App>>,
    Path((source_id, fingerprint)): Path<(SourceId, Sha256)>,
) -> Result<StatusCode, ApiError> {
    let promoter = &app.pipeline.parser_promoter;
    promoter.reject_proposal(&source_id, &fingerprint).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn set_parser_acceptance(
    State(app): State<Arc<App>>,
    person: Person,
    Json(setting): Json<ParserAcceptanceSetting>,
) -> Result<StatusCode, ApiError> {
    save_parser_acceptance(&app.pipeline.editor(&person), &setting).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn reset_parser_acceptance(
    State(app): State<Arc<App>>,
    person: Person,
    Json(source_id): Json<SourceId>,
) -> Result<StatusCode, ApiError> {
    remove_own_parser_acceptance(&app.pipeline.editor(&person), source_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
struct ShownRule {
    #[serde(flatten)]
    known: KnownRule,
    tests: RuleTests,
}

async fn show_rules(State(app): State<Arc<App>>) -> Result<Json<Vec<ShownRule>>, ApiError> {
    let book = &app.pipeline.rule_book;
    let mut tests = book.tests().await?;
    let rules = book.rules().await?.into_iter().map(|known| ShownRule {
        tests: tests.remove(&known.rule.rule_id).unwrap_or_default(),
        known,
    });
    Ok(Json(rules.collect()))
}

/// A rule in the Sigma format.
#[derive(Deserialize)]
struct NewRule {
    sigma: String,
    #[serde(default)]
    tests: RuleTests,
}

async fn try_rule(
    State(app): State<Arc<App>>,
    Json(new): Json<NewRule>,
) -> Result<Json<Trial>, ApiError> {
    Ok(Json(app.pipeline.rule_trials.run(&new.sigma).await?))
}

async fn test_new_rule(
    State(app): State<Arc<App>>,
    Json(new): Json<NewRule>,
) -> Result<Json<Vec<TestResult>>, ApiError> {
    let rule = read_sigma_rule(&new.sigma).map_err(TrialError::from)?;
    let trials = &app.pipeline.rule_trials;
    Ok(Json(trials.test(&rule, &new.tests).await?))
}

#[derive(Deserialize)]
struct PastedLog {
    /// It says which source the log is from.
    sigma: String,
    log: String,
}

/// What a rule sees of a log, so that a person does not have to write the fields of a test. It stores nothing.
async fn show_events_of_log(
    State(app): State<Arc<App>>,
    Json(pasted): Json<PastedLog>,
) -> Result<Json<Vec<Value>>, ApiError> {
    let rule = read_sigma_rule(&pasted.sigma).map_err(TrialError::from)?;
    let guide = &app.pipeline.log_guide;
    let events = guide.read_log(&rule.source_id, &pasted.log).await?;
    let events = events.map_err(|problem| {
        ApiError::bad_request(&format!("the parser cannot read it: {problem}"))
    })?;
    Ok(Json(events))
}

async fn test_known_rule(
    State(app): State<Arc<App>>,
    Path(rule_id): Path<Id>,
) -> Result<Json<Vec<TestResult>>, ApiError> {
    let book = &app.pipeline.rule_book;
    let mut rules = book.rules().await?.into_iter();
    let known = rules.find(|it| it.rule.rule_id == rule_id);
    let known = known.ok_or(RuleError::Unknown)?;
    let tests = book.tests().await?.remove(&rule_id).unwrap_or_default();
    let trials = &app.pipeline.rule_trials;
    Ok(Json(trials.test(&known.rule, &tests).await?))
}

/// Asks a model, which can take minutes. The person saves the draft, or does not.
async fn write_rule(
    State(app): State<Arc<App>>,
    Json(wish): Json<RuleWish>,
) -> Result<Json<Answer>, ApiError> {
    refuse_at_the_spending_limit(&app).await?;
    Ok(Json(app.pipeline.rule_writer.write(&wish).await?))
}

async fn refuse_at_the_spending_limit(app: &App) -> Result<(), ApiError> {
    match app.pipeline.spending_limit.status().await?.is_reached {
        true => Err(ApiError::bad_request(
            &"the spending limit of today is reached, so no model is asked",
        )),
        false => Ok(()),
    }
}

async fn show_log_types(State(app): State<Arc<App>>) -> Result<Json<Vec<LogType>>, ApiError> {
    Ok(Json(app.pipeline.log_guide.log_types().await?))
}

async fn show_fields_of_log_type(
    State(app): State<Arc<App>>,
    Path(source_id): Path<SourceId>,
) -> Result<Json<LogTypeFields>, ApiError> {
    Ok(Json(app.pipeline.log_guide.fields(&source_id).await?))
}

/// A model reads the web, which can take minutes. Nothing is saved.
async fn find_example_log(
    State(app): State<Arc<App>>,
    Json(wish): Json<ExampleWish>,
) -> Result<Json<log_guide::Answer>, ApiError> {
    refuse_at_the_spending_limit(&app).await?;
    Ok(Json(app.pipeline.log_guide.find_example(&wish).await?))
}

async fn save_rule(
    State(app): State<Arc<App>>,
    person: Person,
    Json(new): Json<NewRule>,
) -> Result<Json<Rule>, ApiError> {
    let trial = app.pipeline.rule_trials.run(&new.sigma).await?;
    let results = app.pipeline.rule_trials.test(&trial.rule, &new.tests);
    let results = results.await?;
    let failed = results.iter().filter(|it| !it.is_passed()).count();
    if failed > 0 {
        return Err(ApiError::bad_request(&format!(
            "the rule is not saved, because it fails {failed} of its {} tests",
            results.len()
        )));
    }
    Ok(Json(
        app.pipeline
            .rule_book
            .save(&app.pipeline.editor(&person), trial, new.tests)
            .await?,
    ))
}

async fn switch_rule(
    State(app): State<Arc<App>>,
    person: Person,
    Path(rule_id): Path<Id>,
    Json(is_on): Json<bool>,
) -> Result<StatusCode, ApiError> {
    app.pipeline
        .rule_book
        .switch(&app.pipeline.editor(&person), &rule_id, is_on)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn receive_alert(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<StatusCode, ApiError> {
    let shown = headers.get(header::AUTHORIZATION);
    let expected = own_credential(&app.pipeline.secrets).await?;
    if shown.is_none_or(|it| *it != *expected) {
        return Err(ApiError {
            status: StatusCode::UNAUTHORIZED,
            message: "only the pipeline itself may send alerts here".to_owned(),
        });
    }
    app.received.add(body);
    Ok(StatusCode::NO_CONTENT)
}

async fn new_provider(
    State(app): State<Arc<App>>,
    person: Person,
    Json(new): Json<NewProvider>,
) -> Result<StatusCode, SignInError> {
    add_provider(&app.pipeline.editor(&person), &app.pipeline.secrets, new).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn ingestion_script() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/javascript")],
        INGESTION_SCRIPT,
    )
}

async fn search_events(
    State(app): State<Arc<App>>,
    Json(search): Json<EventSearch>,
) -> Result<Json<FoundEvents>, ApiError> {
    let LocalPipeline {
        query_engine, kv, ..
    } = &*app.pipeline;
    Ok(Json(find_events(&**query_engine, &**kv, &search).await?))
}

async fn show_days_of_value(
    State(app): State<Arc<App>>,
    Json(search): Json<ValueSearch>,
) -> Result<Json<QueryPage>, ApiError> {
    let LocalPipeline {
        query_engine, kv, ..
    } = &*app.pipeline;
    Ok(Json(days_of_value(&**query_engine, &**kv, &search).await?))
}

async fn show_trends(
    State(app): State<Arc<App>>,
    Query(request): Query<TrendRequest>,
) -> Result<Json<QueryPage>, ApiError> {
    Ok(Json(trends(&*app.pipeline.query_engine, &request).await?))
}

async fn samples() -> Json<Value> {
    Json(
        SAMPLES
            .into_iter()
            .map(|(source, files)| (source, json!(files)))
            .collect(),
    )
}

async fn pause(State(app): State<Arc<App>>) {
    app.pipeline.pause(true);
}

async fn resume(State(app): State<Arc<App>>) {
    app.pipeline.pause(false);
}

async fn step(State(app): State<Arc<App>>) -> ApiResult {
    let delivered = app.pipeline.step().await?;
    Ok(Json(json!({ "delivered": delivered })))
}

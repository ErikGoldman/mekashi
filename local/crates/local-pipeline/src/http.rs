use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use budget::save_budget;
use console::{ChannelError, Judgment, give_verdict};
use detect::{KnownRule, Rule, RuleError, Trial};
use local_adapters::SystemClock;
use model_gateway::AssignmentError;
use parsers::{PromotionError, UnreadableRecord, give_up};
use serde::Deserialize;
use serde_json::{Value, json};
use siem_contracts::interfaces::Budget;
use siem_contracts::{
    BlobPath, BudgetSetting, ErrorKind, Id, InterfaceError, Microusd, ModelTask, NonEmptyText,
    QueryPage, RawTtl, SourceId, SpendContext, Stage, TraceId,
};
use storage::TableSize;
use uuid::Uuid;

use crate::alert_channels::{
    NewChannel, RECEIVER_PATH, ReceivedAlerts, add_channel, enable_channel,
};
use crate::made_up::UsualVolume;
use crate::models::{Assign, NewModel, Permissions, add_model, change_permissions};
use crate::parser_lab::{self, LabError, NewParser, Replay, RollBack};
use crate::pipeline::WatchRequest;
use crate::search::{EventSearch, FoundEvents, TrendRequest, find_events, trends};
use crate::{Inspector, LocalPipeline};

const PAGE: &str = include_str!("../ui/index.html");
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
}

/// The intake endpoint that senders use, and beside it the page and what the page needs.
pub fn router(pipeline: Arc<LocalPipeline>) -> Router {
    let endpoint = ingest::router(pipeline.endpoint.clone());
    let app = Arc::new(App {
        inspector: Inspector::new(pipeline.clone()),
        pipeline,
        received: ReceivedAlerts::default(),
    });
    Router::new()
        .route("/", get(|| async { Html(PAGE) }))
        .route("/api/overview", get(overview))
        .route("/api/requests/{message_id}", get(request))
        .route("/api/raw-files/{*path}", get(raw_file))
        .route("/api/signals/{signal_id}", get(signal))
        .route("/api/cases/{case_id}", get(case))
        .route("/api/results/{*path}", get(query_result))
        .route("/api/cases/{case_id}/verdict", post(judge))
        .route("/api/events", get(search_events))
        .route("/api/trends", get(show_trends))
        .route("/api/samples", get(samples))
        .route("/api/watch", post(watch))
        .route("/api/raw-ttl", post(set_raw_ttl))
        .route("/api/budgets", post(set_budget))
        .route("/api/costs", post(make_up_a_cost))
        .route("/api/channels", post(new_channel))
        .route("/api/channels/{channel_id}/enabled", post(set_enabled))
        .route("/api/channels/{channel_id}/try", post(try_channel))
        .route("/api/models", post(new_model))
        .route("/api/models/{name}/permissions", post(set_permissions))
        .route("/api/assignments", post(assign))
        .route("/api/assignments/{task}/restore", post(restore))
        .route("/api/rules", get(show_rules).post(save_rule))
        .route("/api/rules/try", post(try_rule))
        .route("/api/rules/{rule_id}/on", post(switch_rule))
        .route("/api/parsers/{source_id}", get(show_parsers))
        .route("/api/parsers/{source_id}/check", post(check_parser))
        .route("/api/parsers/{source_id}/promote", post(promote_parser))
        .route("/api/parsers/{source_id}/roll-back", post(roll_back_parser))
        .route("/api/parsers/{source_id}/replay", post(replay))
        .route(RECEIVER_PATH, post(receive_alert))
        .route("/api/given-up-logs", post(give_up_log))
        .route("/api/tables", get(show_tables))
        .route("/api/tables/merge", post(merge_small_files))
        .route("/api/slow-attacks/look", post(look_for_slow_attacks))
        .route("/api/volumes/check", post(check_volumes))
        .route("/api/usual-volumes", post(make_up_a_usual_volume))
        .route("/api/pause", post(pause))
        .route("/api/resume", post(resume))
        .route("/api/step", post(step))
        .with_state(app)
        .merge(endpoint)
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
            RuleError::NotImported(_) | RuleError::TooManyMatches(_) => Self::bad_request(&error),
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
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

type ApiResult = Result<Json<Value>, ApiError>;

async fn overview(State(app): State<Arc<App>>) -> ApiResult {
    let mut overview = app.inspector.overview().await?;
    overview["received_alerts"] = json!(app.received.all());
    Ok(Json(overview))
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
    Json(request): Json<WatchRequest>,
) -> Result<StatusCode, ApiError> {
    app.pipeline.watch(request).await?;
    Ok(StatusCode::NO_CONTENT)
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
    Json(log): Json<GivenUpLog>,
) -> Result<StatusCode, ApiError> {
    let record = UnreadableRecord {
        source_id: log.source_id,
        path: log.path,
        record_index: log.record_index,
        promotion_seq: log.promotion_seq,
    };
    give_up(&*app.pipeline.kv, &record).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn show_tables(State(app): State<Arc<App>>) -> Result<Json<Vec<TableSize>>, ApiError> {
    Ok(Json(app.pipeline.table_sizes().await?))
}

async fn merge_small_files(State(app): State<Arc<App>>) -> ApiResult {
    let report = app.pipeline.merge_small_files().await?;
    Ok(Json(json!({ "merged": report.merged })))
}

async fn set_raw_ttl(State(app): State<Arc<App>>, Json(raw_ttl): Json<RawTtl>) -> ApiResult {
    let report = app.pipeline.keep_raw_files(raw_ttl).await?;
    Ok(Json(
        json!({ "deleted": report.deleted, "failed": report.failed }),
    ))
}

async fn set_budget(
    State(app): State<Arc<App>>,
    Json(setting): Json<BudgetSetting>,
) -> Result<StatusCode, ApiError> {
    save_budget(&*app.pipeline.kv, &setting).await?;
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
    Path(case_id): Path<Id>,
    Json(judgment): Json<Judgment>,
) -> Result<StatusCode, ApiError> {
    let LocalPipeline { kv, queues, .. } = &*app.pipeline;
    let user = "whoever uses this page".parse().expect("it is not empty");
    let clock = &SystemClock;
    give_verdict(&**kv, &*queues.verdicts, clock, user, case_id, judgment).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn new_channel(State(app): State<Arc<App>>, Json(new): Json<NewChannel>) -> ApiResult {
    let pipeline = &app.pipeline;
    let channel_id = add_channel(&*pipeline.kv, &pipeline.secrets, new).await?;
    Ok(Json(json!({ "channel_id": channel_id })))
}

async fn set_enabled(
    State(app): State<Arc<App>>,
    Path(channel_id): Path<Id>,
    Json(enabled): Json<bool>,
) -> Result<StatusCode, ApiError> {
    enable_channel(&*app.pipeline.kv, &channel_id, enabled).await?;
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
    Json(new): Json<NewModel>,
) -> Result<StatusCode, ApiError> {
    add_model(&*app.pipeline.kv, &app.pipeline.secrets, new).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn set_permissions(
    State(app): State<Arc<App>>,
    Path(name): Path<NonEmptyText>,
    Json(permissions): Json<Permissions>,
) -> Result<StatusCode, ApiError> {
    change_permissions(&*app.pipeline.kv, &name, permissions).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn assign(
    State(app): State<Arc<App>>,
    Json(assign): Json<Assign>,
) -> Result<StatusCode, ApiError> {
    app.pipeline.models.assign(assign.into()).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn restore(
    State(app): State<Arc<App>>,
    Path(task): Path<ModelTask>,
) -> Result<StatusCode, ApiError> {
    app.pipeline.models.restore(task).await?;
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
    Path(source_id): Path<SourceId>,
    Json(new): Json<NewParser>,
) -> ApiResult {
    let promoter = &app.pipeline.parser_promoter;
    Ok(Json(parser_lab::promote(promoter, source_id, new).await?))
}

async fn roll_back_parser(
    State(app): State<Arc<App>>,
    Path(source_id): Path<SourceId>,
    Json(request): Json<RollBack>,
) -> ApiResult {
    let promoter = &app.pipeline.parser_promoter;
    Ok(Json(
        parser_lab::roll_back(promoter, &source_id, request).await?,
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

async fn show_rules(State(app): State<Arc<App>>) -> Result<Json<Vec<KnownRule>>, ApiError> {
    Ok(Json(app.pipeline.rule_book.rules().await?))
}

/// A rule in the Sigma format.
#[derive(Deserialize)]
struct NewRule {
    sigma: String,
}

async fn try_rule(
    State(app): State<Arc<App>>,
    Json(new): Json<NewRule>,
) -> Result<Json<Trial>, ApiError> {
    let LocalPipeline {
        rule_book, events, ..
    } = &*app.pipeline;
    Ok(Json(
        rule_book
            .try_out(&new.sigma, &**events, &SystemClock)
            .await?,
    ))
}

async fn save_rule(
    State(app): State<Arc<App>>,
    Json(new): Json<NewRule>,
) -> Result<Json<Rule>, ApiError> {
    let LocalPipeline {
        rule_book, events, ..
    } = &*app.pipeline;
    Ok(Json(
        rule_book.save(&new.sigma, &**events, &SystemClock).await?,
    ))
}

async fn switch_rule(
    State(app): State<Arc<App>>,
    Path(rule_id): Path<Id>,
    Json(is_on): Json<bool>,
) -> Result<StatusCode, ApiError> {
    app.pipeline.rule_book.switch(&rule_id, is_on).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn receive_alert(State(app): State<Arc<App>>, Json(body): Json<Value>) {
    app.received.add(body);
}

async fn search_events(
    State(app): State<Arc<App>>,
    Query(search): Query<EventSearch>,
) -> Result<Json<FoundEvents>, ApiError> {
    Ok(Json(
        find_events(&*app.pipeline.query_engine, &search).await?,
    ))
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

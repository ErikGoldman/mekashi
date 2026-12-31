//! What people set about the events of a source: which fields group them, what can be searched for, and which times
//! can be right. And what goes wrong with the times.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use detect::late_senders;
use parsers::{
    IndexSettingError, event_time_settings, fields_of, group_field_settings, index_field_settings,
    preview_index, remove_own_event_times, remove_own_group_fields, save_event_times,
    save_group_fields, save_index_fields, save_index_types,
};
use serde::Deserialize;
use serde_json::{Value, json};
use siem_contracts::indexed_values::index_types;
use siem_contracts::settings::default_event_times;
use siem_contracts::{
    EventTimesSetting, GroupFieldsSetting, IndexField, IndexFieldsSetting, IndexTypesSetting,
    SourceId,
};

use sign_in::Person;

use super::{ApiError, ApiResult, App};
use crate::search::{newest_events, unlikely_times};

pub(super) fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/ingestion", get(show))
        .route("/api/group-fields", post(set_group_fields))
        .route("/api/group-fields/reset", post(reset_group_fields))
        .route("/api/index-types", post(set_index_types))
        .route("/api/index-fields", post(set_index_fields))
        .route("/api/index-fields/found/{source_id}", get(find_fields))
        .route("/api/index-fields/preview", post(preview))
        .route("/api/event-times", post(set_event_times))
        .route("/api/event-times/reset", post(reset_event_times))
        .route("/api/event-times/unlikely", get(show_unlikely_times))
        .route("/api/late-senders/check", post(check_lateness))
}

async fn show(State(app): State<Arc<App>>) -> ApiResult {
    let kv = &*app.pipeline.kv;
    let mut late = Vec::new();
    let mut not_listed = 0;
    for of_source in late_senders(kv).await? {
        not_listed += of_source.more;
        let senders = of_source.late.iter();
        late.extend(senders.map(|sender| {
            json!({
                "source_id": of_source.source_id,
                "sender": sender,
                "likely_cause": sender.likely_cause(),
            })
        }));
    }
    Ok(Json(json!({
        "group_fields": group_field_settings(kv).await?,
        "index_types": index_types(kv).await?,
        "index_fields": index_field_settings(kv).await?,
        "event_times": event_time_settings(kv).await?,
        "default_event_times": default_event_times(),
        "late_senders": late,
        "late_senders_not_listed": not_listed,
    })))
}

async fn set_group_fields(
    State(app): State<Arc<App>>,
    person: Person,
    Json(setting): Json<GroupFieldsSetting>,
) -> Result<StatusCode, ApiError> {
    save_group_fields(&app.pipeline.editor(&person), &setting).await?;
    apply(&app).await
}

async fn reset_group_fields(
    State(app): State<Arc<App>>,
    person: Person,
    Json(source_id): Json<SourceId>,
) -> Result<StatusCode, ApiError> {
    remove_own_group_fields(&app.pipeline.editor(&person), source_id).await?;
    apply(&app).await
}

async fn set_index_types(
    State(app): State<Arc<App>>,
    person: Person,
    Json(setting): Json<IndexTypesSetting>,
) -> Result<StatusCode, ApiError> {
    save_index_types(&app.pipeline.editor(&person), &setting).await?;
    apply(&app).await
}

async fn set_index_fields(
    State(app): State<Arc<App>>,
    person: Person,
    Json(setting): Json<IndexFieldsSetting>,
) -> Result<StatusCode, ApiError> {
    save_index_fields(&app.pipeline.editor(&person), &setting).await?;
    apply(&app).await
}

async fn set_event_times(
    State(app): State<Arc<App>>,
    person: Person,
    Json(setting): Json<EventTimesSetting>,
) -> Result<StatusCode, ApiError> {
    save_event_times(&app.pipeline.editor(&person), &setting).await?;
    apply(&app).await
}

async fn reset_event_times(
    State(app): State<Arc<App>>,
    person: Person,
    Json(source_id): Json<SourceId>,
) -> Result<StatusCode, ApiError> {
    remove_own_event_times(&app.pipeline.editor(&person), source_id).await?;
    apply(&app).await
}

/// A job would do it a little later. But a person expects that the next log follows the new setting.
async fn apply(app: &App) -> Result<StatusCode, ApiError> {
    app.pipeline.parser_promoter.apply_settings().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Of the newest events, so that a person can pick a field by its values.
async fn find_fields(State(app): State<Arc<App>>, Path(source_id): Path<SourceId>) -> ApiResult {
    let events = newest_events(&*app.pipeline.query_engine, &source_id).await?;
    Ok(Json(json!(fields_of(&events))))
}

#[derive(Deserialize)]
struct Preview {
    source_id: SourceId,
    index_fields: Vec<IndexField>,
}

async fn preview(State(app): State<Arc<App>>, Json(request): Json<Preview>) -> ApiResult {
    let events = newest_events(&*app.pipeline.query_engine, &request.source_id).await?;
    let types = index_types(&*app.pipeline.kv).await?;
    let values = preview_index(&events, &request.index_fields, &types);
    Ok(Json(json!({ "events": events.len(), "values": values })))
}

async fn show_unlikely_times(
    State(app): State<Arc<App>>,
) -> Result<Json<Vec<Vec<Value>>>, ApiError> {
    let found = unlikely_times(&*app.pipeline.query_engine).await?;
    Ok(Json(found.rows))
}

async fn check_lateness(State(app): State<Arc<App>>) -> ApiResult {
    let report = app.pipeline.check_lateness().await?;
    Ok(Json(
        json!({ "told": report.told, "failed": report.failed }),
    ))
}

impl From<IndexSettingError> for ApiError {
    fn from(error: IndexSettingError) -> Self {
        match error {
            IndexSettingError::Interface(error) => error.into(),
            _ => Self::bad_request(&error),
        }
    }
}

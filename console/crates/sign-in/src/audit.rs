//! What people can look up later about who came in.

use serde_json::{Map, Value, json};
use siem_contracts::Result;
use siem_contracts::interfaces::{Clock, Kv};
use siem_contracts::own_logs::{OwnLog, OwnSource};
use uuid::Uuid;

pub(crate) enum Visit {
    SignsIn,
    /// Nobody has this name, or the proof was wrong.
    IsRefused,
    SignsOut,
}

/// Call it before a visit begins, so that nobody comes in unnoticed.
pub(crate) async fn note_visit(
    kv: &dyn Kv,
    clock: &dyn Clock,
    visit: Visit,
    name: Option<&str>,
    provider_id: Option<&str>,
) -> Result<()> {
    let kind = match visit {
        Visit::SignsIn | Visit::IsRefused => "sign_in",
        Visit::SignsOut => "sign_out",
    };
    let fields = json!({
        "kind": kind,
        "user": name,
        "is_success": !matches!(visit, Visit::IsRefused),
        "provider": provider_id,
    });
    let log = OwnLog::new(OwnSource::Audit, clock.now(), object(fields));
    log.leave(kv, &new_log_id()).await?;
    Ok(())
}

pub(crate) fn new_log_id() -> String {
    Uuid::new_v4().simple().to_string()
}

pub(crate) fn object(fields: Value) -> Map<String, Value> {
    match fields {
        Value::Object(fields) => fields,
        _ => unreachable!("every log is a JSON object"),
    }
}

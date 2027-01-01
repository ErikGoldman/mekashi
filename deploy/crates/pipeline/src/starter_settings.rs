use parsers::install_starter_parsers;
use siem_contracts::identity::sha256;
use siem_contracts::interfaces::{Kv, KvKey};
use siem_contracts::own_logs::{OwnSource, is_own_source};
use siem_contracts::{
    BudgetScope, ErrorKind, InterfaceError, NonEmptyText, Result, SchemaVersion, Source, SourceId,
    SourceScope, Stage, kv_keys,
};

const GROUP_FIELDS: &str = include_str!("../../../../contracts/fixtures/golden/group_fields.json");
const INDEX_TYPES: &str = include_str!("../../../../contracts/fixtures/golden/index_types.json");
const INDEX_FIELDS: &str = include_str!("../../../../contracts/fixtures/golden/index_fields.json");

/// An alarm names nobody, so those of one part of the system belong together.
const ALARM_GROUP_FIELDS: &str = include_str!("alarm_group_fields.json");

/// Anybody who makes up names can make these costs grow, so people hear of it even if nobody thought of a budget.
const RUNNING_COUNTS_BUDGET: &str = include_str!("running_counts_budget.json");

/// Gives a new installation the parsers, the group fields, what people can search for and a first budget. It leaves those alone that are there already.
pub async fn install_starter_settings(kv: &dyn Kv) -> Result<()> {
    let of_running_counts = BudgetScope::Stage {
        stage: Stage::RunningCounts,
    };
    for (key, setting) in [
        (kv_keys::group_fields(&SourceScope::Global), GROUP_FIELDS),
        (
            kv_keys::group_fields(&SourceScope::Source(OwnSource::System.id())),
            ALARM_GROUP_FIELDS,
        ),
        (kv_keys::index_types(), INDEX_TYPES),
        (kv_keys::index_fields(&SourceScope::Global), INDEX_FIELDS),
        (kv_keys::budget(&of_running_counts), RUNNING_COUNTS_BUDGET),
    ] {
        unless_there(create(kv, &key, setting).await)?;
    }
    install_starter_parsers(kv).await
}

/// Lets a sender in. Nobody outside can have a source of this system itself. Returns `conflict` if the source exists, because
/// its credential is another one then.
pub async fn add_source(
    kv: &dyn Kv,
    source_id: SourceId,
    name: NonEmptyText,
    credential: &str,
) -> Result<()> {
    if is_own_source(&source_id) {
        let message = format!("{} is for the logs of Mekashi itself", source_id.as_str());
        return Err(InterfaceError::new(ErrorKind::Permanent, message));
    }
    let source = Source {
        schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
        source_id,
        name,
        enabled: true,
        credential_digests: vec![sha256(credential.as_bytes())],
    };
    let value = serde_json::to_string(&source).expect("a source is valid JSON");
    create(kv, &kv_keys::source(&source.source_id), &value).await
}

async fn create(kv: &dyn Kv, key: &KvKey, value: &str) -> Result<()> {
    kv.put_if_absent(key, value, None).await.map(|_| ())
}

pub fn unless_there(created: Result<()>) -> Result<()> {
    match created {
        Err(error) if error.kind == ErrorKind::Conflict => Ok(()),
        others => others,
    }
}

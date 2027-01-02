use std::num::NonZeroU64;

use parsers::install_starter_parsers;
use siem_contracts::identity::sha256;
use siem_contracts::interfaces::{Kv, KvKey};
use siem_contracts::own_logs::is_own_source;
use siem_contracts::settings::save_record;
use siem_contracts::test_log::test_source;
use siem_contracts::{
    BudgetScope, ErrorKind, InterfaceError, NonEmptyText, RawTtl, RawTtlSetting, Result,
    SchemaVersion, Source, SourceId, SourceScope, Stage, kv_keys,
};

use uuid::Uuid;

const GROUP_FIELDS: &str = include_str!("../../../../contracts/fixtures/golden/group_fields.json");
const INDEX_TYPES: &str = include_str!("../../../../contracts/fixtures/golden/index_types.json");
const INDEX_FIELDS: &str = include_str!("../../../../contracts/fixtures/golden/index_fields.json");

/// Anybody who makes up names can make these costs grow, so people hear of it even if nobody thought of a budget.
const RUNNING_COUNTS_BUDGET: &str = include_str!("running_counts_budget.json");

/// Gives a new installation the parsers, the group fields, what people can search for and a first budget. It leaves those alone that are there already.
pub async fn install_starter_settings(kv: &dyn Kv) -> Result<()> {
    let of_running_counts = BudgetScope::Stage {
        stage: Stage::RunningCounts,
    };
    for (key, setting) in [
        (kv_keys::group_fields(&SourceScope::Global), GROUP_FIELDS),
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
    let source = enabled_source(source_id, name, credential);
    let value = serde_json::to_string(&source).expect("a source is valid JSON");
    create(kv, &kv_keys::source(&source.source_id), &value).await
}

/// Each half has 122 random bits.
pub fn new_credential() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

/// Lets in the test logs of this system itself. Their files are of no use to anybody, so they go after a day. It can be called
/// again, also with another credential.
pub async fn install_test_source(kv: &dyn Kv, credential: &str) -> Result<()> {
    let name = NonEmptyText::try_from("Test logs of Mekashi itself").expect("it is not empty");
    let source = enabled_source(test_source(), name, credential);
    save_record(kv, &kv_keys::source(&source.source_id), &source).await?;
    let raw_ttl = RawTtlSetting {
        schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
        scope: SourceScope::Source(source.source_id),
        raw_ttl: RawTtl::Days(NonZeroU64::MIN),
    };
    save_record(kv, &kv_keys::raw_ttl(&raw_ttl.scope), &raw_ttl).await
}

fn enabled_source(source_id: SourceId, name: NonEmptyText, credential: &str) -> Source {
    Source {
        schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
        source_id,
        name,
        enabled: true,
        credential_digests: vec![sha256(credential.as_bytes())],
    }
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

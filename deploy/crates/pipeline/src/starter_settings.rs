use parsers::install_starter_parsers;
use siem_contracts::identity::sha256;
use siem_contracts::interfaces::{Kv, KvKey};
use siem_contracts::{
    ErrorKind, NonEmptyText, Result, SchemaVersion, Source, SourceId, SourceScope, kv_keys,
};

const GROUP_FIELDS: &str = include_str!("../../../../contracts/fixtures/golden/group_fields.json");
const INDEX_TYPES: &str = include_str!("../../../../contracts/fixtures/golden/index_types.json");
const INDEX_FIELDS: &str = include_str!("../../../../contracts/fixtures/golden/index_fields.json");

/// Gives a new installation the parsers, the group fields and what people can search for. It leaves those alone that are there already.
pub async fn install_starter_settings(kv: &dyn Kv) -> Result<()> {
    for (key, setting) in [
        (kv_keys::group_fields(&SourceScope::Global), GROUP_FIELDS),
        (kv_keys::index_types(), INDEX_TYPES),
        (kv_keys::index_fields(&SourceScope::Global), INDEX_FIELDS),
    ] {
        unless_there(create(kv, &key, setting).await)?;
    }
    install_starter_parsers(kv).await
}

/// Lets a sender in. Returns `conflict` if the source exists, because its credential is another one then.
pub async fn add_source(
    kv: &dyn Kv,
    source_id: SourceId,
    name: NonEmptyText,
    credential: &str,
) -> Result<()> {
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

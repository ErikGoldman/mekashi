use aws_config::SdkConfig;
use pipeline::{add_source, install_starter_settings};
use siem_contracts::{NonEmptyText, Result, SourceId};
use uuid::Uuid;

use crate::Places;

/// Returns the credential for the sender. Nobody can read it again, because only its digest is stored.
pub async fn new_source(
    places: &Places,
    config: &SdkConfig,
    source_id: SourceId,
    name: NonEmptyText,
) -> Result<String> {
    let kv = places.kv(config);
    install_starter_settings(&kv).await?;
    let credential = new_credential();
    add_source(&kv, source_id, name, &credential).await?;
    Ok(credential)
}

/// Each half has 122 random bits.
fn new_credential() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

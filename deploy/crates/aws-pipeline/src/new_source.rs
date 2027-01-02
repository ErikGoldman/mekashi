use aws_adapters::SecretsManager;
use aws_config::SdkConfig;
use pipeline::{add_source, install_starter_settings, install_test_source, new_credential};
use siem_contracts::interfaces::Secrets;
use siem_contracts::test_log::TEST_CREDENTIAL;
use siem_contracts::{ErrorKind, NonEmptyText, Result, SourceId};

use crate::Places;

/// Returns the credential for the sender. Nobody can read it again, because only its digest is stored. A new installation also
/// gets what it needs to send test logs to itself.
pub async fn new_source(
    places: &Places,
    secrets: &SecretsManager,
    config: &SdkConfig,
    source_id: SourceId,
    name: NonEmptyText,
) -> Result<String> {
    let kv = places.kv(config);
    install_starter_settings(&kv).await?;
    install_test_source(&kv, &test_credential(secrets).await?).await?;
    let credential = new_credential();
    add_source(&kv, source_id, name, &credential).await?;
    Ok(credential)
}

/// The one that is there already, or a new one. Only the tester reads it, so nobody prints it.
async fn test_credential(secrets: &SecretsManager) -> Result<String> {
    match secrets.get(TEST_CREDENTIAL).await {
        Err(error) if error.kind == ErrorKind::NotFound => {
            let credential = new_credential();
            secrets.fill(TEST_CREDENTIAL, &credential).await?;
            Ok(credential)
        }
        found => found,
    }
}

use local_adapters::LocalSecrets;
use serde::Deserialize;
use siem_contracts::{Id, NonEmptyText, SettingEditor};
use sign_in::{Grant, OidcSetting, SignInError, save_sign_in_provider};
use uuid::Uuid;

/// A provider of identities that a person adds on the page.
#[derive(Deserialize)]
pub struct NewProvider {
    name: NonEmptyText,
    issuer: NonEmptyText,
    client_id: NonEmptyText,
    client_secret: NonEmptyText,
    access: Vec<Grant>,
    groups_claim: Option<NonEmptyText>,
    vouches_for_addresses: bool,
}

pub async fn add_provider(
    editor: &SettingEditor<'_>,
    secrets: &LocalSecrets,
    new: NewProvider,
) -> Result<(), SignInError> {
    let provider_id = Id::try_from(Uuid::new_v4().to_string()).expect("hex digits and hyphens");
    let secret_name = format!("sign-in-provider-{}", provider_id.as_str());
    secrets.put(&secret_name, &new.client_secret).await?;
    let setting = OidcSetting {
        provider_id,
        name: new.name,
        issuer: new.issuer,
        client_id: new.client_id,
        client_secret_ref: secret_name.parse().expect("it is not empty"),
        access: new.access,
        groups_claim: new.groups_claim,
        scim: None,
        vouches_for_addresses: new.vouches_for_addresses,
        is_enabled: true,
    };
    save_sign_in_provider(editor, &setting).await
}

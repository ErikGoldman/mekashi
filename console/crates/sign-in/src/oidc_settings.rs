use serde::{Deserialize, Serialize};
use siem_contracts::interfaces::{Kv, KvKey};
use siem_contracts::settings::all_records;
use siem_contracts::{
    ErrorKind, Id, InterfaceError, NonEmptyText, Result, SettingEditor, SettingName,
    protected_address,
};

use crate::access::Grant;
use crate::error::SignInError;

const PROVIDERS: &str = "sign_in_provider";

/// A provider that speaks OpenID Connect.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OidcSetting {
    pub provider_id: Id,
    /// People see it on the sign-in page.
    pub name: NonEmptyText,
    /// Exactly as the provider writes it. For Microsoft, it must name one organization.
    pub issuer: NonEmptyText,
    pub client_id: NonEmptyText,
    /// The name of a secret that exists already.
    pub client_secret_ref: NonEmptyText,
    /// Who may come in, and as what. A change counts at once, also for people who are signed in.
    pub access: Vec<Grant>,
    /// The field of a signed token that names the groups or roles of a person. None if the provider sends none there.
    pub groups_claim: Option<NonEmptyText>,
    /// None if the provider does not tell us about its people over SCIM.
    pub scim: Option<ScimSetting>,
    /// Trusts addresses about which the provider does not say that it checked them. Microsoft never says so. It is
    /// safe only if the issuer belongs to the own organization, which then decides who has which address.
    pub vouches_for_addresses: bool,
    pub is_enabled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScimSetting {
    pub(crate) directory_id: String,
    pub(crate) token_hash: String,
}

pub async fn sign_in_providers(kv: &dyn Kv) -> Result<Vec<OidcSetting>> {
    all_records(kv, PROVIDERS).await
}

pub async fn save_sign_in_provider(
    editor: &SettingEditor<'_>,
    setting: &OidcSetting,
) -> std::result::Result<(), SignInError> {
    protected_address(&setting.issuer)
        .map_err(|error| SignInError::NotPossible(format!("Issuer: {error}")))?;
    check_access(&setting.access)?;
    let key = key(&setting.provider_id);
    Ok(editor
        .save(SettingName::SignInProvider, &key, setting)
        .await?)
}

#[derive(Clone)]
pub(crate) enum ProviderChange {
    Enabled(bool),
    Access(Access),
    Scim(Option<ScimSetting>),
}

#[derive(Clone, Deserialize)]
pub(crate) struct Access {
    access: Vec<Grant>,
    groups_claim: Option<NonEmptyText>,
}

impl ProviderChange {
    pub fn of(&self, setting: OidcSetting) -> OidcSetting {
        match self.clone() {
            Self::Enabled(is_enabled) => OidcSetting {
                is_enabled,
                ..setting
            },
            Self::Access(Access {
                access,
                groups_claim,
            }) => OidcSetting {
                access,
                groups_claim,
                ..setting
            },
            Self::Scim(scim) => OidcSetting { scim, ..setting },
        }
    }
}

pub(crate) async fn change_sign_in_provider(
    editor: &SettingEditor<'_>,
    provider_id: &Id,
    change: ProviderChange,
) -> std::result::Result<(), SignInError> {
    if let ProviderChange::Access(access) = &change {
        check_access(&access.access)?;
    }
    let change = |setting: Option<OidcSetting>| {
        let setting = setting.ok_or_else(|| {
            let message = format!("there is no provider {}", provider_id.as_str());
            InterfaceError::new(ErrorKind::NotFound, message)
        })?;
        Ok(change.of(setting))
    };
    let key = key(provider_id);
    editor
        .change(SettingName::SignInProvider, &key, change)
        .await?;
    Ok(())
}

fn check_access(access: &[Grant]) -> std::result::Result<(), SignInError> {
    match access.iter().all(|grant| grant.to.is_readable()) {
        true => Ok(()),
        false => {
            let message = "Write whole addresses, and domains without @, each without spaces";
            Err(SignInError::NotPossible(message.to_owned()))
        }
    }
}

fn key(provider_id: &Id) -> KvKey {
    KvKey {
        partition: PROVIDERS.into(),
        sort: provider_id.to_string(),
    }
}

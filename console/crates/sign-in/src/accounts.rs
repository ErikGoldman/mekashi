use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use siem_contracts::interfaces::{Kv, KvKey};
use siem_contracts::settings::{all_records, find_record};
use siem_contracts::{ErrorKind, InterfaceError, NonEmptyText, Result, SettingEditor, SettingName};

use crate::access::Role;

const ACCOUNTS: &str = "account";
/// As long as the longest e-mail address.
const MAX_NAME_BYTES: usize = 254;

/// Never changes, and never belongs to another person later, because the history names people by it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct AccountName(NonEmptyText);

#[derive(Debug, thiserror::Error)]
#[error("a name has 1 to {MAX_NAME_BYTES} letters without accents, digits or signs, and no spaces")]
pub struct InvalidName;

impl TryFrom<String> for AccountName {
    type Error = InvalidName;

    fn try_from(text: String) -> std::result::Result<Self, InvalidName> {
        let is_valid =
            text.len() <= MAX_NAME_BYTES && text.bytes().all(|byte| byte.is_ascii_graphic());
        let name = text.to_ascii_lowercase().parse();
        match name {
            Ok(name) if is_valid => Ok(Self(name)),
            _ => Err(InvalidName),
        }
    }
}

impl fmt::Display for AccountName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl AccountName {
    pub fn text(&self) -> &NonEmptyText {
        &self.0
    }
}

/// How an identity provider names a person. An e-mail address can get another owner, but this cannot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub issuer: String,
    pub subject: String,
}

/// An account is never deleted.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Account {
    pub name: AccountName,
    pub is_enabled: bool,
    /// How often all sessions were ended. A session has the number from its start, and is over once this is higher.
    pub generation: u64,
    /// None if the person signs in with a password.
    pub identity: Option<Identity>,
    /// None if the person comes from a provider. Then the settings of the provider say it.
    pub role: Option<Role>,
}

/// How somebody proves who they are.
pub(crate) enum Proves {
    WithPassword(Role),
    AtProvider(Identity),
}

#[derive(Clone)]
pub(crate) struct Accounts {
    pub kv: Arc<dyn Kv>,
}

impl Accounts {
    pub async fn all(&self) -> Result<Vec<Account>> {
        all_records(&*self.kv, ACCOUNTS).await
    }

    pub async fn find(&self, name: &AccountName) -> Result<Option<Account>> {
        find_record(&*self.kv, &key(name)).await
    }

    /// Fails with a conflict if the name is taken.
    pub async fn create(
        &self,
        editor: &SettingEditor<'_>,
        name: &AccountName,
        proves: Proves,
    ) -> Result<Account> {
        let (identity, role) = match proves {
            Proves::WithPassword(role) => (None, Some(role)),
            Proves::AtProvider(identity) => (Some(identity), None),
        };
        let new = |old: Option<Account>| match old {
            Some(_) => {
                let message = format!("there is already an account {name}");
                Err(InterfaceError::new(ErrorKind::Conflict, message))
            }
            None => Ok(Account {
                name: name.clone(),
                is_enabled: true,
                generation: 0,
                identity,
                role,
            }),
        };
        editor.change(SettingName::Account, &key(name), new).await
    }

    pub async fn change_role(
        &self,
        editor: &SettingEditor<'_>,
        name: &AccountName,
        role: Role,
    ) -> Result<Account> {
        let change = |account| Account {
            role: Some(role),
            ..account
        };
        self.change(editor, name, change).await
    }

    pub async fn enable(&self, editor: &SettingEditor<'_>, name: &AccountName) -> Result<Account> {
        let enable = |account| Account {
            is_enabled: true,
            ..account
        };
        self.change(editor, name, enable).await
    }

    /// Enables it, and makes it an admin if it has a password.
    pub async fn rescue(&self, editor: &SettingEditor<'_>, name: &AccountName) -> Result<Account> {
        let rescue = |account: Account| Account {
            is_enabled: true,
            role: account.role.map(|_| Role::Admin),
            ..account
        };
        self.change(editor, name, rescue).await
    }

    /// Ends its sessions too.
    pub async fn disable(&self, editor: &SettingEditor<'_>, name: &AccountName) -> Result<Account> {
        let disable = |account| Account {
            is_enabled: false,
            ..without_sessions(account)
        };
        self.change(editor, name, disable).await
    }

    pub async fn end_sessions(
        &self,
        editor: &SettingEditor<'_>,
        name: &AccountName,
    ) -> Result<Account> {
        self.change(editor, name, without_sessions).await
    }

    async fn change(
        &self,
        editor: &SettingEditor<'_>,
        name: &AccountName,
        change: impl FnOnce(Account) -> Account,
    ) -> Result<Account> {
        let change = |old: Option<Account>| {
            let message = format!("there is no account {name}");
            old.map(change)
                .ok_or_else(|| InterfaceError::new(ErrorKind::NotFound, message))
        };
        editor
            .change(SettingName::Account, &key(name), change)
            .await
    }
}

fn without_sessions(account: Account) -> Account {
    Account {
        generation: account.generation + 1,
        ..account
    }
}

fn key(name: &AccountName) -> KvKey {
    KvKey {
        partition: ACCOUNTS.into(),
        sort: name.to_string(),
    }
}

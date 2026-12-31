//! The accounts of this system itself, with a name and a password.

use std::sync::Arc;

use async_trait::async_trait;

use crate::accounts::{Account, AccountName, Accounts};
use crate::browsers::{Browser, Browsers};
use crate::error::SignInError;
use crate::passwords::Passwords;
use crate::providers::{Fields, FormProvider};

pub(crate) struct OwnAccounts {
    pub accounts: Accounts,
    pub browsers: Browsers,
    pub passwords: Arc<Passwords>,
}

#[async_trait]
impl FormProvider for OwnAccounts {
    fn id(&self) -> &str {
        "password"
    }

    fn name(&self) -> &str {
        "Name and password"
    }

    async fn check(&self, fields: &Fields, browser: &Browser) -> Result<Account, SignInError> {
        let field = |name: &str| fields.get(name).cloned().unwrap_or_default();
        let entered = field("name").to_ascii_lowercase();
        self.browsers.count_try(&entered, browser).await?;
        let name = AccountName::try_from(entered).ok();
        // Before the password. Otherwise somebody could get in with an old one while it changes.
        let account = match &name {
            Some(name) => self.accounts.find(name).await?,
            None => None,
        };
        let is_right = self
            .passwords
            .is_right(name.as_ref(), field("password"))
            .await?;
        match account {
            Some(account) if is_right && account.is_enabled => Ok(account),
            _ => Err(SignInError::WrongPassword),
        }
    }
}

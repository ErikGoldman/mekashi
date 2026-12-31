use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use ureq::Agent;

use crate::access::Role;
use crate::accounts::{Account, Accounts, Identity};
use crate::browsers::{Browser, Browsers};
use crate::error::SignInError;
use crate::oidc::OidcProvider;
use crate::oidc_settings::sign_in_providers;
use crate::one_time_codes::OneTimeCodes;
use crate::own_accounts::OwnAccounts;
use crate::page_address::PageAddress;
use crate::passwords::Passwords;
use crate::sign_in::SignInServices;
use crate::times::MINUTE_MS;

/// One way to prove who somebody is. Only this crate knows which one a person used.
#[derive(Clone)]
pub(crate) enum Provider {
    /// The person enters something on the sign-in page, such as a password.
    Form(Arc<dyn FormProvider>),
    /// The browser goes to another place and comes back.
    Elsewhere(Arc<dyn ElsewhereProvider>),
}

/// The fields of a form, or of the address with which a browser comes back.
pub(crate) type Fields = BTreeMap<String, String>;

#[async_trait]
pub(crate) trait FormProvider: Send + Sync {
    fn id(&self) -> &str;
    fn name(&self) -> &str;
    /// Returns an enabled account, as it was before the check.
    async fn check(&self, fields: &Fields, browser: &Browser) -> Result<Account, SignInError>;
}

#[async_trait]
pub(crate) trait ElsewhereProvider: Send + Sync {
    fn id(&self) -> &str;
    fn name(&self) -> &str;
    /// Returns where the browser goes.
    async fn start(&self, browser: &Browser) -> Result<String, SignInError>;
    /// The browser came back.
    async fn finish(&self, fields: &Fields, browser: &Browser) -> Result<Arrival, SignInError>;
    /// What our settings let somebody do, by what is known about them. None if they may not come in.
    async fn standing(&self, known: &Known) -> Result<Option<Standing>, SignInError>;
    /// Adds what the provider has told us apart from the sign-in.
    async fn recognize(&self, said: Said) -> Result<Known, SignInError>;
    /// Asks the provider whether the person may still come in. `token` is the last one that it gave for this.
    async fn ask_again(&self, identity: &Identity, token: String) -> SecondAnswer;
}

/// Somebody who came from a provider.
pub(crate) struct Arrival {
    /// It is enabled.
    pub account: Account,
    pub known: Known,
    /// With it the provider can be asked again. Not every provider gives one.
    pub token: Option<String>,
}

/// What a provider says about a person in a signed token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Said {
    pub address: String,
    pub groups: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Known {
    pub said: Said,
    /// Of the person in the directory that the provider sends over SCIM.
    pub member_id: Option<String>,
}

pub(crate) struct Standing {
    pub role: Role,
    /// Those in the directory, in addition to those that the provider said.
    pub directory_groups: Vec<String>,
}

pub(crate) enum SecondAnswer {
    /// What is None is as before.
    StillIn {
        said: Option<Said>,
        token: Option<String>,
    },
    /// The provider does not let the person in any more.
    Gone,
    /// It gave no answer that says anything about the person.
    Unknown,
}

/// All ways to sign in.
#[derive(Clone)]
pub(crate) struct Providers {
    pub services: SignInServices,
    pub page: PageAddress,
    pub accounts: Accounts,
    pub browsers: Browsers,
    pub passwords: Arc<Passwords>,
    pub http: Agent,
}

impl Providers {
    /// Those that a person can choose from now.
    pub async fn enabled(&self) -> Result<Vec<Provider>, SignInError> {
        let own = OwnAccounts {
            accounts: self.accounts.clone(),
            browsers: self.browsers.clone(),
            passwords: self.passwords.clone(),
        };
        let mut providers = vec![Provider::Form(Arc::new(own))];
        for setting in sign_in_providers(&*self.services.kv).await? {
            if setting.is_enabled {
                providers.push(Provider::Elsewhere(Arc::new(OidcProvider {
                    setting,
                    page: self.page.clone(),
                    kv: self.services.kv.clone(),
                    clock: self.services.clock.clone(),
                    secrets: self.services.secrets.clone(),
                    accounts: self.accounts.clone(),
                    started: OneTimeCodes::new(&self.services, "started_sign_in", 10 * MINUTE_MS),
                    http: self.http.clone(),
                })));
            }
        }
        Ok(providers)
    }

    /// None if there is no such provider, or it is disabled.
    pub async fn find(&self, provider_id: &str) -> Result<Option<Provider>, SignInError> {
        let mut enabled = self.enabled().await?.into_iter();
        Ok(enabled.find(|provider| provider.id() == provider_id))
    }
}

impl Provider {
    pub fn id(&self) -> &str {
        match self {
            Self::Form(provider) => provider.id(),
            Self::Elsewhere(provider) => provider.id(),
        }
    }

    pub fn name(&self) -> &str {
        match self {
            Self::Form(provider) => provider.name(),
            Self::Elsewhere(provider) => provider.name(),
        }
    }
}

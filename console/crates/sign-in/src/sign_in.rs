use std::sync::Arc;

use serde::{Deserialize, Serialize};
use siem_contracts::decisions::{DecisionProgram, OneTimeCode, SessionCheck};
use siem_contracts::interfaces::{Clock, Kv, Secrets};
use siem_contracts::{Id, SettingEditor};

use crate::access::Role;
use crate::accounts::{Account, AccountName, Accounts, Proves};
use crate::audit::{Visit, note_visit};
use crate::browsers::{Browser, Browsers};
use crate::directory::new_id;
use crate::error::{Refusal, SignInError};
use crate::oidc::http_agent;
use crate::oidc_settings::{
    ProviderChange, ScimSetting, change_sign_in_provider, sign_in_providers,
};
use crate::one_time_codes::OneTimeCodes;
use crate::page_address::PageAddress;
use crate::passwords::{Passwords, check_new_password};
use crate::person::{Person, editor};
use crate::providers::{ElsewhereProvider, Fields, Provider, Providers};
use crate::secret::{hash, new_secret};
use crate::sessions::{Asked, Origin, Sessions};
use crate::times::DAY_MS;

/// What the sign-in needs from outside.
#[derive(Clone)]
pub struct SignInServices {
    pub kv: Arc<dyn Kv>,
    pub clock: Arc<dyn Clock>,
    /// Has the credentials for the identity providers.
    pub secrets: Arc<dyn Secrets>,
    pub session_check: Arc<dyn DecisionProgram<SessionCheck>>,
    pub one_time_code: Arc<dyn DecisionProgram<OneTimeCode>>,
}

/// Knows who is signed in, and lets people in.
pub struct SignIn {
    pub(crate) page: PageAddress,
    pub(crate) services: SignInServices,
    accounts: Accounts,
    sessions: Sessions,
    browsers: Browsers,
    passwords: Arc<Passwords>,
    invitations: OneTimeCodes,
    pub(crate) providers: Providers,
}

/// What a link lets its owner do.
#[derive(Serialize, Deserialize)]
enum Invitation {
    /// Choose a name and a password, as long as there is no account at all.
    FirstAccount,
    /// Choose a password, as long as the sessions of the account were not ended since.
    Password { name: AccountName, generation: u64 },
}

/// What somebody enters who came with a link.
#[derive(Deserialize)]
pub(crate) struct Acceptance {
    pub(crate) code: String,
    /// Only for the first account.
    pub(crate) name: Option<String>,
    pub(crate) password: String,
}

impl SignIn {
    pub fn new(services: SignInServices, page: PageAddress) -> Self {
        let SignInServices { kv, clock, .. } = &services;
        let accounts = Accounts { kv: kv.clone() };
        let browsers = Browsers {
            kv: kv.clone(),
            clock: clock.clone(),
        };
        let passwords = Arc::new(Passwords::new(kv.clone()));
        let providers = Providers {
            services: services.clone(),
            page: page.clone(),
            accounts: accounts.clone(),
            browsers: browsers.clone(),
            passwords: passwords.clone(),
            http: http_agent(),
        };
        Self {
            sessions: Sessions {
                kv: kv.clone(),
                clock: clock.clone(),
                accounts: accounts.clone(),
                providers: providers.clone(),
                program: services.session_check.clone(),
            },
            invitations: OneTimeCodes::new(&services, "invitation", DAY_MS),
            browsers,
            passwords,
            providers,
            accounts,
            page,
            services,
        }
    }

    /// A link with which somebody makes the first account. None if there is an account.
    pub async fn first_account_link(&self) -> Result<Option<String>, SignInError> {
        if !self.accounts.all().await?.is_empty() {
            return Ok(None);
        }
        let code = self.invitations.give(Invitation::FirstAccount).await?;
        Ok(Some(self.page.at(&format!("/sign-in#first={code}"))))
    }

    pub async fn accounts(&self) -> Result<Vec<Account>, SignInError> {
        Ok(self.accounts.all().await?)
    }

    /// Returns a link with which the person chooses a password.
    pub async fn add_account(
        &self,
        editor: &SettingEditor<'_>,
        name: &AccountName,
        role: Role,
    ) -> Result<String, SignInError> {
        let account = self
            .accounts
            .create(editor, name, Proves::WithPassword(role))
            .await?;
        self.password_link(account).await
    }

    /// For somebody who forgot the password. The old one works until the link is used.
    pub async fn new_password_link(&self, name: &AccountName) -> Result<String, SignInError> {
        let account = self.accounts.find(name).await?;
        let account = account.ok_or_else(|| not_possible(format!("There is no account {name}")))?;
        self.password_link(account).await
    }

    async fn password_link(&self, account: Account) -> Result<String, SignInError> {
        if account.identity.is_some() {
            return Err(not_possible("This person signs in at a provider"));
        }
        if !account.is_enabled {
            return Err(not_possible("Enable the account first"));
        }
        let invitation = Invitation::Password {
            name: account.name,
            generation: account.generation,
        };
        let code = self.invitations.give(invitation).await?;
        Ok(self.page.at(&format!("/sign-in#password={code}")))
    }

    /// For whoever runs the server, if nobody can sign in any more. Creates or enables the account, and makes it
    /// an admin.
    pub async fn rescue(
        &self,
        editor: &SettingEditor<'_>,
        name: &AccountName,
    ) -> Result<String, SignInError> {
        match self.accounts.find(name).await? {
            None => self.add_account(editor, name, Role::Admin).await,
            Some(_) => {
                let account = self.accounts.rescue(editor, name).await?;
                self.password_link(account).await
            }
        }
    }

    /// Nobody can disable their own account, so there is always somebody left who can enable others.
    pub async fn enable_account(
        &self,
        person: &Person,
        name: &AccountName,
        is_enabled: bool,
    ) -> Result<(), SignInError> {
        let editor = person.editor(&*self.services.kv, &*self.services.clock);
        if is_enabled {
            self.accounts.enable(&editor, name).await?;
        } else if name.text() == person.name() {
            return Err(not_possible("Ask somebody else to disable your account"));
        } else {
            self.accounts.disable(&editor, name).await?;
        }
        Ok(())
    }

    /// Only for accounts with a password. Nobody can change their own, so there is always an admin left.
    pub(crate) async fn change_role(
        &self,
        person: &Person,
        name: &AccountName,
        role: Role,
    ) -> Result<(), SignInError> {
        if name.text() == person.name() {
            return Err(not_possible("Ask somebody else to change your role"));
        }
        let account = self.accounts.find(name).await?;
        if account.is_some_and(|account| account.identity.is_some()) {
            return Err(not_possible(
                "The settings of the provider say what this person may do",
            ));
        }
        let editor = person.editor(&*self.services.kv, &*self.services.clock);
        self.accounts.change_role(&editor, name, role).await?;
        Ok(())
    }

    /// Lets the provider tell us about its people and groups. Returns the token that it needs, which nobody sees again. If it
    /// had one already, that one is over, and what it told us stays.
    pub(crate) async fn start_scim(
        &self,
        person: &Person,
        provider_id: &Id,
    ) -> Result<String, SignInError> {
        let settings = sign_in_providers(&*self.services.kv).await?;
        let mut settings = settings.into_iter();
        let setting = settings.find(|it| it.provider_id == *provider_id);
        let old = setting.and_then(|setting| setting.scim);
        let token = new_secret();
        let scim = ScimSetting {
            directory_id: old.map_or_else(new_id, |old| old.directory_id),
            token_hash: hash(&token),
        };
        self.change_provider(person, provider_id, ProviderChange::Scim(Some(scim)))
            .await?;
        Ok(token)
    }

    /// Where the provider sends it.
    pub(crate) fn scim_address(&self, provider_id: &str) -> String {
        self.page.at(&format!("/scim/{provider_id}/v2"))
    }

    /// It counts at once, also for people who are signed in. Nobody can take it from themselves to be an admin.
    pub(crate) async fn change_provider(
        &self,
        person: &Person,
        provider_id: &Id,
        change: ProviderChange,
    ) -> Result<(), SignInError> {
        let settings = sign_in_providers(&*self.services.kv).await?;
        let setting = settings
            .into_iter()
            .find(|it| it.provider_id == *provider_id);
        let setting = setting.ok_or_else(|| not_possible("There is no such provider"))?;
        if person.is_demoted_by(&change.of(setting)) {
            return Err(not_possible(
                "You would be no admin any more. Ask somebody else",
            ));
        }
        let editor = person.editor(&*self.services.kv, &*self.services.clock);
        change_sign_in_provider(&editor, provider_id, change).await
    }

    /// Returns the secret of a new session, like all that follow.
    pub(crate) async fn with_form(
        &self,
        provider_id: &str,
        fields: &Fields,
        browser: &Browser,
    ) -> Result<String, SignInError> {
        match self.provider(provider_id).await? {
            Provider::Form(provider) => {
                let checked = provider.check(fields, browser).await;
                if let Err(SignInError::WrongPassword) = &checked {
                    let name = self.known_name(fields).await?;
                    let name = name.as_ref().map(|name| name.text().as_str());
                    self.note(Visit::IsRefused, name, Some(provider_id)).await?;
                }
                self.let_in(&checked?, None, browser).await
            }
            Provider::Elsewhere(_) => Err(not_possible("This provider has no form")),
        }
    }

    /// Returns where the browser goes to sign in.
    pub(crate) async fn start_elsewhere(
        &self,
        provider_id: &str,
        browser: &Browser,
    ) -> Result<String, SignInError> {
        self.elsewhere(provider_id).await?.start(browser).await
    }

    pub(crate) async fn finish_elsewhere(
        &self,
        provider_id: &str,
        fields: &Fields,
        browser: &Browser,
    ) -> Result<String, SignInError> {
        let provider = self.elsewhere(provider_id).await?;
        let arrival = provider.finish(fields, browser).await?;
        let origin = Origin {
            provider_id: provider_id.to_owned(),
            known: arrival.known,
            token: arrival.token,
        };
        self.let_in(&arrival.account, Some(origin), browser).await
    }

    async fn elsewhere(
        &self,
        provider_id: &str,
    ) -> Result<Arc<dyn ElsewhereProvider>, SignInError> {
        match self.provider(provider_id).await? {
            Provider::Elsewhere(provider) => Ok(provider),
            Provider::Form(_) => Err(not_possible("This provider has a form")),
        }
    }

    async fn provider(&self, provider_id: &str) -> Result<Provider, SignInError> {
        let provider = self.providers.find(provider_id).await?;
        provider.ok_or_else(|| not_possible("There is no such way to sign in"))
    }

    /// Sets the password that somebody chose who came with a link.
    pub(crate) async fn accept(
        &self,
        acceptance: Acceptance,
        browser: &Browser,
    ) -> Result<String, SignInError> {
        let shown = self
            .invitations
            .find::<Invitation>(&acceptance.code)
            .await?;
        let shown = shown.ok_or(Refusal::LinkUsed)?;
        // Before the link is used up, so that a person can try again.
        check_new_password(&acceptance.password)?;
        let (name, is_right) = self.whose(shown.meaning(), acceptance.name).await?;
        let invitation = self.invitations.use_up(shown, is_right).await?;
        let invitation = invitation.ok_or(Refusal::LinkUsed)?;
        let SignInServices { kv, clock, .. } = &self.services;
        let editor = editor(name.text().clone(), &**kv, &**clock);
        // First. Then nobody can get in with the old password after its sessions are ended, and a first account that
        // exists always has a password.
        self.passwords.save(&name, acceptance.password).await?;
        let account = match invitation {
            Invitation::FirstAccount => {
                let proves = Proves::WithPassword(Role::Admin);
                self.accounts.create(&editor, &name, proves).await?
            }
            Invitation::Password { .. } => self.accounts.end_sessions(&editor, &name).await?,
        };
        self.let_in(&account, None, browser).await
    }

    /// Returns whose password the link sets, and whether it still may. `entered` counts only for the first account.
    async fn whose(
        &self,
        invitation: &Invitation,
        entered: Option<String>,
    ) -> Result<(AccountName, bool), SignInError> {
        match invitation {
            Invitation::FirstAccount => {
                let name = AccountName::try_from(entered.unwrap_or_default())
                    .map_err(|error| not_possible(&error))?;
                Ok((name, self.accounts.all().await?.is_empty()))
            }
            Invitation::Password { name, generation } => {
                let account = self.accounts.find(name).await?;
                let is_as_it_was =
                    |account: Account| account.is_enabled && account.generation == *generation;
                Ok((name.clone(), account.is_some_and(is_as_it_was)))
            }
        }
    }

    async fn let_in(
        &self,
        account: &Account,
        origin: Option<Origin>,
        browser: &Browser,
    ) -> Result<String, SignInError> {
        let provider_id = origin.as_ref().map(|origin| origin.provider_id.as_str());
        let name = account.name.text();
        self.note(Visit::SignsIn, Some(name), provider_id).await?;
        self.browsers.remember(name, browser).await?;
        self.sessions.start(account, origin).await
    }

    /// None if there is no such account. Somebody can have entered the password in the wrong place, and nobody may find it in
    /// the logs.
    async fn known_name(&self, fields: &Fields) -> Result<Option<AccountName>, SignInError> {
        let entered = fields.get("name").map(|name| name.to_ascii_lowercase());
        let Some(Ok(name)) = entered.map(AccountName::try_from) else {
            return Ok(None);
        };
        let account = self.accounts.find(&name).await?;
        Ok(account.map(|account| account.name))
    }

    async fn note(
        &self,
        visit: Visit,
        name: Option<&str>,
        provider_id: Option<&str>,
    ) -> Result<(), SignInError> {
        let SignInServices { kv, clock, .. } = &self.services;
        Ok(note_visit(&**kv, &**clock, visit, name, provider_id).await?)
    }

    pub(crate) async fn check(
        &self,
        secret: Option<&str>,
        asked: Asked,
    ) -> Result<Person, SignInError> {
        self.sessions.check(secret, asked).await
    }

    /// With this start, browsers refuse the cookie from any other place, also from another host of the same domain.
    pub(crate) fn session_cookie_name(&self) -> &'static str {
        match self.page.is_encrypted() {
            true => "__Host-session",
            false => "session",
        }
    }

    pub(crate) async fn sign_out(&self, secret: &str) -> Result<(), SignInError> {
        if let Some(name) = self.sessions.owner(secret).await? {
            self.note(Visit::SignsOut, Some(name.text()), None).await?;
        }
        self.sessions.end(secret).await
    }
}

fn not_possible(reason: impl ToString) -> SignInError {
    SignInError::NotPossible(reason.to_string())
}

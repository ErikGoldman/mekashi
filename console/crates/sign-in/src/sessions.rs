use std::sync::Arc;

use serde::{Deserialize, Serialize};
use siem_contracts::decisions::{
    AccountFacts, DecisionProgram, ProviderFacts, RequestDecision, RequestFacts, SessionCheck,
    SessionFacts,
};
use siem_contracts::interfaces::{Clock, Kv, KvKey};
use siem_contracts::settings::{expire_record, find_record, find_with_version};
use siem_contracts::{ErrorKind, Timestamp};

use crate::access::Role;
use crate::accounts::{Account, AccountName, Accounts};
use crate::error::SignInError;
use crate::person::{CameFrom, Person};
use crate::providers::{ElsewhereProvider, Known, Provider, Providers, SecondAnswer, Standing};
use crate::secret::{hash, new_secret, open, seal};
use crate::times::{HOUR_MS, MINUTE_MS, after, unix_ms};

const SESSIONS: &str = "session";
/// The database forgets a session then. V38 has the same limit, and decides.
const LONGEST_MS: i64 = 12 * HOUR_MS;
/// Longer than an answer of a provider can take. A provider that gives none is not asked more often.
const ASK_AGAIN_AFTER_MS: i64 = MINUTE_MS;

#[derive(Clone, Serialize, Deserialize)]
struct Session {
    account: AccountName,
    generation: u64,
    started_at: Timestamp,
    last_used: Timestamp,
    /// None if the person signed in with a password of this system.
    origin: Option<StoredOrigin>,
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredOrigin {
    provider_id: String,
    known: Known,
    confirmed_at: Timestamp,
    /// When somebody last started to ask the provider again.
    asked_at: Timestamp,
    /// Only the secret of the session opens it.
    sealed_token: Option<String>,
}

/// From where somebody came who starts a session.
pub(crate) struct Origin {
    pub provider_id: String,
    pub known: Known,
    pub token: Option<String>,
}

/// A session as it was read from the database.
struct Seen {
    session: Session,
    version: String,
    account: Option<Account>,
    provider: Option<Arc<dyn ElsewhereProvider>>,
    /// What the provider and our settings say about the person. None if they came from no provider, or may not come in.
    standing: Option<Standing>,
}

#[derive(Clone)]
pub(crate) struct Sessions {
    pub kv: Arc<dyn Kv>,
    pub clock: Arc<dyn Clock>,
    pub accounts: Accounts,
    pub providers: Providers,
    pub program: Arc<dyn DecisionProgram<SessionCheck>>,
}

/// What a browser says about a request.
#[derive(Clone, Copy)]
pub(crate) struct Asked {
    pub is_change: bool,
    pub is_from_our_page: bool,
    pub needs_admin: bool,
}

impl Seen {
    fn role(&self) -> Option<Role> {
        match self.session.origin {
            Some(_) => self.standing.as_ref().map(|standing| standing.role),
            None => self.account.as_ref().and_then(|account| account.role),
        }
    }
}

impl Sessions {
    /// `account` is as it was before the person proved who they are. If it was disabled since, the session is over
    /// before it starts. Returns the secret that the browser keeps.
    pub async fn start(
        &self,
        account: &Account,
        origin: Option<Origin>,
    ) -> Result<String, SignInError> {
        let secret = new_secret();
        let now = self.clock.now();
        let origin = origin.map(|origin| StoredOrigin {
            provider_id: origin.provider_id,
            known: origin.known,
            confirmed_at: now.clone(),
            asked_at: now.clone(),
            sealed_token: origin.token.map(|token| seal(&secret, &token)),
        });
        let session = Session {
            account: account.name.clone(),
            generation: account.generation,
            started_at: now.clone(),
            last_used: now,
            origin,
        };
        let until = after(&session.started_at, LONGEST_MS);
        self.kv
            .put_if_absent(&key(&secret), &to_json(&session), Some(&until))
            .await?;
        Ok(secret)
    }

    pub async fn check(&self, secret: Option<&str>, asked: Asked) -> Result<Person, SignInError> {
        let secret = secret.ok_or(SignInError::NoSession)?;
        let mut seen = self.find(secret).await?;
        let is_silent = seen.session.origin.as_ref().is_some_and(|origin| {
            let wait_until = after(&origin.asked_at, ASK_AGAIN_AFTER_MS);
            origin.sealed_token.is_none() || self.clock.now() < wait_until
        });
        let mut decision = self.decide(&seen, asked, is_silent).await?;
        if decision == RequestDecision::AskProvider {
            self.ask_provider(secret, seen).await?;
            seen = self.find(secret).await?;
            decision = self.decide(&seen, asked, true).await?;
        }
        match decision {
            RequestDecision::SignIn | RequestDecision::AskProvider => {
                return Err(SignInError::NoSession);
            }
            RequestDecision::ForeignPage => return Err(SignInError::ForeignPage),
            RequestDecision::AdminsOnly => return Err(SignInError::AdminsOnly),
            RequestDecision::Pass => {}
            RequestDecision::PassAndNote => {
                let used = Session {
                    last_used: self.clock.now(),
                    ..seen.session.clone()
                };
                // It does not matter if another request noted it, or the person signs out.
                self.replace(secret, &seen.version, &used).await?;
            }
        }
        // Nobody passes without a role, unless the program has a mistake.
        let role = seen.role().ok_or(SignInError::NoSession)?;
        let directory_groups = seen.standing.map(|standing| standing.directory_groups);
        let came_from = seen.session.origin.map(|origin| CameFrom {
            provider_id: origin.provider_id,
            said: origin.known.said,
            directory_groups: directory_groups.unwrap_or_default(),
        });
        let name = seen.session.account.text().clone();
        Ok(Person::new(name, role, came_from))
    }

    async fn find(&self, secret: &str) -> Result<Seen, SignInError> {
        let found: Option<(Session, String)> = find_with_version(&*self.kv, &key(secret)).await?;
        let (session, version) = found.ok_or(SignInError::NoSession)?;
        let provider = match &session.origin {
            Some(origin) => self.providers.find(&origin.provider_id).await?,
            None => None,
        };
        let provider = provider.and_then(|provider| match provider {
            Provider::Elsewhere(provider) => Some(provider),
            Provider::Form(_) => None,
        });
        let standing = match (&provider, &session.origin) {
            (Some(provider), Some(origin)) => provider.standing(&origin.known).await?,
            _ => None,
        };
        Ok(Seen {
            account: self.accounts.find(&session.account).await?,
            provider,
            standing,
            session,
            version,
        })
    }

    async fn decide(
        &self,
        seen: &Seen,
        asked: Asked,
        is_silent: bool,
    ) -> Result<RequestDecision, SignInError> {
        let Seen {
            session,
            account,
            standing,
            ..
        } = seen;
        let facts = RequestFacts {
            session: Some(SessionFacts {
                started_at: unix_ms(&session.started_at),
                last_used: unix_ms(&session.last_used),
                generation: session.generation,
            }),
            account: account.as_ref().map(|account| AccountFacts {
                is_enabled: account.is_enabled,
                generation: account.generation,
            }),
            provider: session.origin.as_ref().map(|origin| ProviderFacts {
                lets_in: standing.is_some(),
                confirmed_at: unix_ms(&origin.confirmed_at),
                is_silent,
            }),
            is_change: asked.is_change,
            is_from_our_page: asked.is_from_our_page,
            needs_admin: asked.needs_admin,
            is_admin: seen.role() == Some(Role::Admin),
            now: unix_ms(&self.clock.now()),
        };
        Ok(self.program.ask(&facts).await?)
    }

    /// Notes in the session what the provider says. Does nothing if another request is asking already, because many
    /// providers take a token only once and end everything if they see it again.
    async fn ask_provider(&self, secret: &str, seen: Seen) -> Result<(), SignInError> {
        let Seen {
            session,
            version,
            account,
            provider,
            ..
        } = seen;
        let identity = account.and_then(|account| account.identity);
        let (Some(origin), Some(identity), Some(provider)) = (&session.origin, identity, provider)
        else {
            return Ok(());
        };
        let sealed = origin.sealed_token.as_deref();
        let Some(token) = sealed.and_then(|sealed| open(secret, sealed)) else {
            return Ok(());
        };
        let claimed = with_origin(&session, |origin| origin.asked_at = self.clock.now());
        if !self.replace(secret, &version, &claimed).await? {
            return Ok(());
        }
        let (sessions, secret) = (self.clone(), secret.to_owned());
        // It goes on if the browser hangs up. Otherwise a new token could be lost, and the old one is used up.
        let asking = tokio::spawn(async move {
            let answer = provider.ask_again(&identity, token).await;
            sessions.note_answer(&secret, &*provider, answer).await
        });
        asking.await.expect("it does not panic")
    }

    async fn note_answer(
        &self,
        secret: &str,
        provider: &dyn ElsewhereProvider,
        answer: SecondAnswer,
    ) -> Result<(), SignInError> {
        let (said, token) = match answer {
            SecondAnswer::Unknown => return Ok(()),
            SecondAnswer::Gone => return self.end(secret).await,
            SecondAnswer::StillIn { said, token } => (said, token),
        };
        let sealed_token = token.map(|token| seal(secret, &token));
        loop {
            let found: Option<(Session, String)> =
                find_with_version(&*self.kv, &key(secret)).await?;
            // The person signed out.
            let Some((session, version)) = found else {
                return Ok(());
            };
            let old = session.origin.as_ref().map(|origin| &origin.known.said);
            let Some(said) = said.as_ref().or(old) else {
                return Ok(());
            };
            let known = provider.recognize(said.clone()).await?;
            let confirmed = with_origin(&session, |origin| {
                origin.confirmed_at = self.clock.now();
                origin.known = known;
                if sealed_token.is_some() {
                    origin.sealed_token.clone_from(&sealed_token);
                }
            });
            // Otherwise another request noted that the session is used.
            if self.replace(secret, &version, &confirmed).await? {
                return Ok(());
            }
        }
    }

    /// Returns false if somebody else changed the session since it was read.
    async fn replace(
        &self,
        secret: &str,
        version: &str,
        session: &Session,
    ) -> Result<bool, SignInError> {
        let until = after(&session.started_at, LONGEST_MS);
        let replaced = self
            .kv
            .compare_and_set(&key(secret), version, &to_json(session), Some(&until))
            .await;
        match replaced {
            Err(error) if error.kind == ErrorKind::Conflict => Ok(false),
            replaced => Ok(replaced.map(|_| true)?),
        }
    }

    /// None if nobody is signed in with this secret.
    pub async fn owner(&self, secret: &str) -> Result<Option<AccountName>, SignInError> {
        let session: Option<Session> = find_record(&*self.kv, &key(secret)).await?;
        Ok(session.map(|session| session.account))
    }

    pub async fn end(&self, secret: &str) -> Result<(), SignInError> {
        loop {
            let session = match self.kv.get(&key(secret)).await {
                Err(error) if error.kind == ErrorKind::NotFound => return Ok(()),
                session => session?,
            };
            match expire_record(&*self.kv, &session, &self.clock.now()).await {
                // Another request noted that the session is used.
                Err(error) if error.kind == ErrorKind::Conflict => {}
                ended => return Ok(ended.map(|_| ())?),
            }
        }
    }
}

fn with_origin(session: &Session, change: impl FnOnce(&mut StoredOrigin)) -> Session {
    let mut session = session.clone();
    session.origin.as_mut().map(change);
    session
}

fn key(secret: &str) -> KvKey {
    KvKey {
        partition: SESSIONS.into(),
        sort: hash(secret),
    }
}

fn to_json(session: &Session) -> String {
    serde_json::to_string(session).expect("a session is valid JSON")
}

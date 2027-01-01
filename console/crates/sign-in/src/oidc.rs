//! Signs people in at a provider that speaks OpenID Connect, such as Google, Microsoft or Okta.

use std::error::Error;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use openidconnect::core::{
    CoreClient, CoreErrorResponseType, CoreProviderMetadata, CoreResponseType, CoreTokenResponse,
};
use openidconnect::{
    AccessTokenHash, AuthenticationFlow, AuthorizationCode, ClientId, ClientSecret, CsrfToken,
    EndpointMaybeSet, EndpointNotSet, EndpointSet, HttpRequest, HttpResponse, IssuerUrl, Nonce,
    NonceVerifier, OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl,
    RefreshToken, RequestTokenError, Scope, TokenResponse,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use siem_contracts::interfaces::{Clock, Kv, KvKey, Secrets};
use siem_contracts::settings::find_record;
use siem_contracts::{ErrorKind, protected_address};
use ureq::Agent;

use crate::access::role_of;
use crate::accounts::{Account, AccountName, Accounts, Identity, Proves};
use crate::browsers::Browser;
use crate::directory::Directory;
use crate::error::{Refusal, SignInError};
use crate::oidc_settings::OidcSetting;
use crate::one_time_codes::OneTimeCodes;
use crate::page_address::PageAddress;
use crate::person::editor;
use crate::providers::{Arrival, ElsewhereProvider, Fields, Known, Said, SecondAnswer, Standing};
use crate::secret::hash;

const IDENTITIES: &str = "identity";
/// Asks for a token with which the provider can be asked again.
const OFFLINE_SCOPE: &str = "offline_access";
const TIME_LIMIT: Duration = Duration::from_secs(10);
const LONGEST_ANSWER_BYTES: u64 = 1024 * 1024;

type Problem = Box<dyn Error + Send + Sync>;
/// It knows where people sign in, and perhaps where codes are exchanged.
type Client = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

pub(crate) struct OidcProvider {
    pub setting: OidcSetting,
    pub page: PageAddress,
    pub kv: Arc<dyn Kv>,
    pub clock: Arc<dyn Clock>,
    pub secrets: Arc<dyn Secrets>,
    pub accounts: Accounts,
    /// The code is the `state` that the provider sends back.
    pub started: OneTimeCodes,
    pub http: Agent,
}

/// What the way back needs.
#[derive(Serialize, Deserialize)]
struct Started {
    provider_id: String,
    /// Otherwise a stranger could start a sign-in and let somebody else finish it.
    browser_hash: String,
    nonce: Nonce,
    verifier: PkceCodeVerifier,
}

/// What the signed token says.
struct Proof {
    identity: Identity,
    address: Option<String>,
    provider_checked_address: bool,
    /// All that the token says. What they are called depends on the provider.
    claims: Map<String, Value>,
    /// To ask the provider again later. The specification calls it a refresh token.
    token: Option<String>,
}

/// None if nobody checked the address.
fn said(proof: &Proof, setting: &OidcSetting) -> Option<Said> {
    let is_checked = proof.provider_checked_address || setting.vouches_for_addresses;
    let claim = setting.groups_claim.as_ref();
    let groups = claim.and_then(|claim| proof.claims.get(claim.as_str()));
    Some(Said {
        address: proof.address.clone().filter(|_| is_checked)?,
        groups: match groups {
            Some(Value::String(group)) => vec![group.clone()],
            Some(Value::Array(groups)) => {
                let groups = groups.iter().filter_map(Value::as_str);
                groups.map(str::to_owned).collect()
            }
            _ => vec![],
        },
    })
}

struct Connected {
    client: Client,
    has_offline_scope: bool,
}

/// Which account an identity has. A record can be missing after a crash, but none is ever wrong.
#[derive(Serialize, Deserialize)]
struct AccountOfIdentity {
    account: AccountName,
}

pub(crate) fn http_agent() -> Agent {
    let config = Agent::config_builder()
        .timeout_global(Some(TIME_LIMIT))
        .http_status_as_error(false)
        // The credential must not go to an address that nobody chose.
        .max_redirects(0)
        .max_redirects_will_error(false)
        .build();
    Agent::new_with_config(config)
}

#[async_trait]
impl ElsewhereProvider for OidcProvider {
    fn id(&self) -> &str {
        self.setting.provider_id.as_str()
    }

    fn name(&self) -> &str {
        &self.setting.name
    }

    async fn start(&self, browser: &Browser) -> Result<String, SignInError> {
        let connected = self.connect(|provider, _| Ok(provider)).await?;
        let Connected {
            client,
            has_offline_scope,
        } = connected;
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let nonce = Nonce::new_random();
        let started = Started {
            provider_id: self.id().to_owned(),
            browser_hash: browser.hash(),
            nonce: nonce.clone(),
            verifier,
        };
        let state = self.started.give(&started).await?;
        let request = client
            .authorize_url(
                AuthenticationFlow::<CoreResponseType>::AuthorizationCode,
                || CsrfToken::new(state),
                || nonce,
            )
            .add_scope(Scope::new("email".to_owned()))
            .set_pkce_challenge(challenge);
        let request = match has_offline_scope {
            true => request.add_scope(Scope::new(OFFLINE_SCOPE.to_owned())),
            // The way of Google. Everybody else must ignore what they do not know.
            false => request
                .add_extra_param("access_type", "offline")
                .add_extra_param("prompt", "consent"),
        };
        let (address, _, _) = request.url();
        Ok(address.into())
    }

    async fn finish(&self, fields: &Fields, browser: &Browser) -> Result<Arrival, SignInError> {
        let started = self.use_up_state(fields, browser).await?;
        // A mix-up of two providers, or the person said no.
        let is_from_provider = fields
            .get("iss")
            .is_none_or(|it| *it == *self.setting.issuer);
        let code = fields.get("code").filter(|_| is_from_provider);
        let Some(code) = code.cloned() else {
            let error = fields.get("error");
            tracing::warn!(
                provider = self.name(),
                ?error,
                "a sign-in was not confirmed"
            );
            return Err(Refusal::NotConfirmed.into());
        };
        let prove = move |it: Connected, http: &Agent| prove(&it.client, http, code, started);
        let proof = self.connect(prove).await?;
        let said = said(&proof, &self.setting).ok_or(Refusal::NotAllowed)?;
        let known = self.recognize(said).await?;
        if self.standing(&known).await?.is_none() {
            return Err(Refusal::NotAllowed.into());
        }
        let account = self.account_of(&known.said.address, proof.identity).await?;
        match account.is_enabled {
            true => Ok(Arrival {
                account,
                known,
                token: proof.token,
            }),
            false => Err(Refusal::Disabled.into()),
        }
    }

    async fn standing(&self, known: &Known) -> Result<Option<Standing>, SignInError> {
        let directory_groups = match (self.directory(), &known.member_id) {
            (Some(directory), Some(member_id)) => directory.groups_of(member_id).await?,
            // The person could be new. Then only the sign-in counts, until the next time that the provider is asked.
            _ => Some(vec![]),
        };
        let Some(directory_groups) = directory_groups else {
            return Ok(None);
        };
        let groups = [&known.said.groups[..], &directory_groups].concat();
        let role = role_of(&self.setting.access, &known.said.address, &groups);
        Ok(role.map(|role| Standing {
            role,
            directory_groups,
        }))
    }

    async fn recognize(&self, said: Said) -> Result<Known, SignInError> {
        let member_id = match self.directory() {
            Some(directory) => directory.member_with(&said.address).await?,
            None => None,
        };
        Ok(Known { said, member_id })
    }

    async fn ask_again(&self, identity: &Identity, token: String) -> SecondAnswer {
        let (identity, setting) = (identity.clone(), self.setting.clone());
        let ask = move |it: Connected, http: &Agent| {
            ask_again(&it.client, http, token, &identity, &setting)
        };
        // Whoever comes back later gets no better answer from an error. `connect` has logged it.
        self.connect(ask).await.unwrap_or(SecondAnswer::Unknown)
    }
}

impl OidcProvider {
    async fn use_up_state(
        &self,
        fields: &Fields,
        browser: &Browser,
    ) -> Result<Started, SignInError> {
        let state = fields.get("state").ok_or(Refusal::NotStartedHere)?;
        let shown = self.started.find::<Started>(state).await?;
        let shown = shown.ok_or(Refusal::NotStartedHere)?;
        let started = shown.meaning();
        let is_right = started.browser_hash == browser.hash() && started.provider_id == self.id();
        let used = self.started.use_up(shown, is_right).await?;
        Ok(used.ok_or(Refusal::NotStartedHere)?)
    }

    /// Reads the current addresses and keys of the provider first.
    async fn connect<T: Send + 'static>(
        &self,
        work: impl FnOnce(Connected, &Agent) -> Result<T, Problem> + Send + 'static,
    ) -> Result<T, SignInError> {
        let secret = self.secrets.get(&self.setting.client_secret_ref).await?;
        let (setting, http) = (self.setting.clone(), self.http.clone());
        let back = self.page.at(&format!("/sign-in/{}/back", self.id()));
        let done = tokio::task::spawn_blocking(move || {
            work(connect(&setting, secret, back, &http)?, &http)
        });
        done.await.expect("it does not panic").map_err(|problem| {
            tracing::warn!(provider = self.name(), %problem, "a sign-in was not confirmed");
            Refusal::NotConfirmed.into()
        })
    }

    /// Finds the account by issuer and subject. The address only names a new one.
    async fn account_of(&self, address: &str, identity: Identity) -> Result<Account, SignInError> {
        let key = identity_key(&identity);
        let known: Option<AccountOfIdentity> = find_record(&*self.kv, &key).await?;
        if let Some(known) = known {
            let account = self.accounts.find(&known.account).await?;
            let is_own = |account: &Account| account.identity.as_ref() == Some(&identity);
            return Ok(account.filter(is_own).ok_or(Refusal::NotAllowed)?);
        }
        let name = AccountName::try_from(address.to_owned()).map_err(|_| Refusal::NotAllowed)?;
        let account = self.create(name, identity).await?;
        let record = AccountOfIdentity {
            account: account.name.clone(),
        };
        let record = serde_json::to_string(&record).expect("a name is valid JSON");
        match self.kv.put_if_absent(&key, &record, None).await {
            // The same person signed in twice at the same moment.
            Err(error) if error.kind == ErrorKind::Conflict => {}
            noted => {
                noted?;
            }
        }
        Ok(account)
    }

    fn directory(&self) -> Option<Directory> {
        let scim = self.setting.scim.as_ref()?;
        Some(Directory {
            kv: self.kv.clone(),
            clock: self.clock.clone(),
            provider_id: self.setting.provider_id.to_string(),
            id: scim.directory_id.clone(),
        })
    }

    async fn create(&self, name: AccountName, identity: Identity) -> Result<Account, SignInError> {
        let editor = editor(self.setting.name.clone(), &*self.kv, &*self.clock);
        let created = self
            .accounts
            .create(&editor, &name, Proves::AtProvider(identity.clone()))
            .await;
        match created {
            Err(error) if error.kind == ErrorKind::Conflict => {
                let existing = self.accounts.find(&name).await?;
                let own = existing.filter(|account| account.identity == Some(identity));
                Ok(own.ok_or(Refusal::NameTaken)?)
            }
            created => Ok(created?),
        }
    }
}

fn connect(
    setting: &OidcSetting,
    secret: String,
    back: String,
    http: &Agent,
) -> Result<Connected, Problem> {
    let issuer = IssuerUrl::new(setting.issuer.to_string())?;
    let provider = CoreProviderMetadata::discover(&issuer, &|request| send(http, request))?;
    let scopes = provider.scopes_supported().into_iter().flatten();
    let has_offline_scope = scopes.into_iter().any(|scope| ***scope == *OFFLINE_SCOPE);
    let client = CoreClient::from_provider_metadata(
        provider,
        ClientId::new(setting.client_id.to_string()),
        Some(ClientSecret::new(secret)),
    );
    Ok(Connected {
        client: client.set_redirect_uri(RedirectUrl::new(back)?),
        has_offline_scope,
    })
}

fn send(http: &Agent, request: HttpRequest) -> Result<HttpResponse, ureq::Error> {
    // The provider names some of the addresses itself.
    protected_address(&request.uri().to_string())
        .map_err(|error| ureq::Error::BadUri(error.to_string()))?;
    let (head, mut body) = http.run(request)?.into_parts();
    let body = body
        .with_config()
        .limit(LONGEST_ANSWER_BYTES)
        .read_to_vec()?;
    Ok(HttpResponse::from_parts(head, body))
}

/// Exchanges the code, and checks signature, issuer, audience, time and nonce of the token.
fn prove(client: &Client, http: &Agent, code: String, started: Started) -> Result<Proof, Problem> {
    let answer = client
        .exchange_code(AuthorizationCode::new(code))?
        .set_pkce_verifier(started.verifier)
        .request(&|request| send(http, request))?;
    let proof = read_proof(client, &answer, &started.nonce)?;
    proof.ok_or_else(|| "the answer has no ID token".into())
}

/// A provider that has closed the account of a person, or taken this system away from them, refuses the token.
fn ask_again(
    client: &Client,
    http: &Agent,
    token: String,
    identity: &Identity,
    setting: &OidcSetting,
) -> Result<SecondAnswer, Problem> {
    let token = RefreshToken::new(token);
    let request = client.exchange_refresh_token(&token)?;
    let answer = match request.request(&|request| send(http, request)) {
        Err(RequestTokenError::ServerResponse(refusal))
            if *refusal.error() == CoreErrorResponseType::InvalidGrant =>
        {
            return Ok(SecondAnswer::Gone);
        }
        answer => answer?,
    };
    let any_nonce = |_: Option<&Nonce>| Ok(());
    Ok(match read_proof(client, &answer, any_nonce)? {
        None => SecondAnswer::StillIn {
            said: None,
            token: new_token(&answer),
        },
        Some(proof) if proof.identity != *identity => SecondAnswer::Gone,
        // Without an address that counts, nobody knows whether the person may still come in.
        Some(proof) => SecondAnswer::StillIn {
            said: Some(said(&proof, setting).ok_or("no address that counts")?),
            token: proof.token,
        },
    })
}

/// None if the answer has no ID token.
fn read_proof(
    client: &Client,
    answer: &CoreTokenResponse,
    nonce: impl NonceVerifier,
) -> Result<Option<Proof>, Problem> {
    let Some(token) = answer.id_token() else {
        return Ok(None);
    };
    let verifier = client.id_token_verifier();
    let claims = token.claims(&verifier, nonce)?;
    if let Some(expected) = claims.access_token_hash() {
        let algorithm = token.signing_alg()?;
        let key = token.signing_key(&verifier)?;
        let actual = AccessTokenHash::from_token(answer.access_token(), algorithm, key)?;
        if actual != *expected {
            return Err("the access token belongs to another ID token".into());
        }
    }
    Ok(Some(Proof {
        identity: Identity {
            issuer: claims.issuer().to_string(),
            subject: claims.subject().to_string(),
        },
        address: claims.email().map(|address| address.to_string()),
        provider_checked_address: claims.email_verified() == Some(true),
        claims: all_claims(&token.to_string())?,
        token: new_token(answer),
    }))
}

/// The library shows only the claims that every provider has. The token must be checked already.
fn all_claims(token: &str) -> Result<Map<String, Value>, Problem> {
    let claims = token.split('.').nth(1).ok_or("the token has no claims")?;
    Ok(serde_json::from_slice(
        &BASE64_URL_SAFE_NO_PAD.decode(claims)?,
    )?)
}

fn new_token(answer: &CoreTokenResponse) -> Option<String> {
    let token = answer.refresh_token();
    token.map(|token| token.secret().clone())
}

fn identity_key(identity: &Identity) -> KvKey {
    let Identity { issuer, subject } = identity;
    KvKey {
        partition: IDENTITIES.into(),
        // Neither an issuer nor a subject has a line break.
        sort: hash(&format!("{issuer}\n{subject}")),
    }
}

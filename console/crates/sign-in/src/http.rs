use std::sync::Arc;

use axum::extract::{Path, Query, Request, State};
use axum::http::{Method, StatusCode, header};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::{Cookie, SameSite};
use serde::Deserialize;
use serde_json::{Value, json};
use siem_contracts::{ErrorKind, Id};

use crate::access::Role;
use crate::accounts::{Account, AccountName};
use crate::browsers::Browser;
use crate::error::{Refusal, SignInError};
use crate::oidc_settings::{Access, ProviderChange, sign_in_providers};
use crate::person::Person;
use crate::providers::{Fields, Provider};
use crate::scim;
use crate::sessions::Asked;
use crate::sign_in::{Acceptance, SignIn};

const SIGN_IN_PAGE: &str = include_str!("../ui/sign-in.html");
const HOME: &str = "/";

/// What is behind the sign-in, by who may use it.
pub struct Pages {
    /// Everybody can look at these. Only admins can change something with them.
    pub usual: Router,
    /// Everybody can also change something with these.
    pub for_analysts: Router,
    /// The other routes are open to nobody else, also to look at.
    pub for_admins: Router,
}

/// What a route asks of a person.
#[derive(Clone, Copy)]
enum Needs {
    AdminToChange,
    Anybody,
    Admin,
}

/// Lets only people who are signed in reach any route, also one that somebody adds later. A handler learns who asks if it
/// takes a [`Person`]. Adds the pages and routes to sign in, and those to manage accounts.
pub fn protect(pages: Pages, sign_in: Arc<SignIn>) -> Router {
    let needing = |needs| from_fn_with_state((sign_in.clone(), needs), require_person);
    let for_analysts = pages.for_analysts.merge(own_session(sign_in.clone()));
    let for_admins = pages.for_admins.merge(administration(sign_in.clone()));
    // This order, because the fallback of the merged router stays. So a stranger does not learn which routes there are.
    for_strangers(sign_in.clone())
        .merge(scim::routes(sign_in.clone()))
        .merge(for_analysts.route_layer(needing(Needs::Anybody)))
        .merge(for_admins.route_layer(needing(Needs::Admin)))
        .merge(pages.usual.layer(needing(Needs::AdminToChange)))
}

fn own_session(sign_in: Arc<SignIn>) -> Router {
    Router::new()
        .route("/api/me", get(me))
        .route("/api/sign-out", post(sign_out))
        .with_state(sign_in)
}

fn administration(sign_in: Arc<SignIn>) -> Router {
    Router::new()
        .route("/api/accounts", get(show_accounts).post(add_account))
        .route("/api/accounts/{name}/password", post(new_password))
        .route("/api/accounts/{name}/enabled", post(enable_account))
        .route("/api/accounts/{name}/role", post(change_role))
        .route("/api/sign-in-providers", get(show_providers))
        .route(
            "/api/sign-in-providers/{provider_id}/enabled",
            post(enable_provider),
        )
        .route(
            "/api/sign-in-providers/{provider_id}/access",
            post(change_access),
        )
        .route(
            "/api/sign-in-providers/{provider_id}/scim",
            post(start_scim).delete(stop_scim),
        )
        .with_state(sign_in)
}

fn for_strangers(sign_in: Arc<SignIn>) -> Router {
    Router::new()
        .route("/sign-in", get(sign_in_page))
        .route("/sign-in/ways", get(ways))
        .route("/sign-in/link", post(accept_link))
        .route("/sign-in/{provider_id}", post(sign_in_with_form))
        .route("/sign-in/{provider_id}/start", post(start_elsewhere))
        .route("/sign-in/{provider_id}/back", get(finish_elsewhere))
        .layer(from_fn_with_state(sign_in.clone(), require_our_page))
        .with_state(sign_in)
}

type App = State<Arc<SignIn>>;

async fn require_person(
    State((sign_in, needs)): State<(Arc<SignIn>, Needs)>,
    jar: CookieJar,
    mut request: Request,
    next: Next,
) -> Response {
    let secret = jar.get(sign_in.session_cookie_name()).map(Cookie::value);
    let checked = sign_in
        .check(secret, asked(&sign_in, &request, needs))
        .await;
    let answer = match checked {
        Ok(person) => {
            request.extensions_mut().insert(person);
            next.run(request).await
        }
        Err(SignInError::NoSession) if is_navigation(&request) => {
            // With the whole address, because this machine has more than one name and only one is right.
            Redirect::to(&sign_in.page.at("/sign-in")).into_response()
        }
        Err(error) => error.into_response(),
    };
    not_for_others(answer)
}

/// Another page could otherwise sign a person in as somebody else, who then sees what the person does.
async fn require_our_page(State(sign_in): App, request: Request, next: Next) -> Response {
    let asked = asked(&sign_in, &request, Needs::Anybody);
    let answer = match asked.is_change && !asked.is_from_our_page {
        true => SignInError::ForeignPage.into_response(),
        false => next.run(request).await,
    };
    not_for_others(answer)
}

fn asked(sign_in: &SignIn, request: &Request, needs: Needs) -> Asked {
    let origin = request.headers().get(header::ORIGIN);
    let is_change = ![Method::GET, Method::HEAD].contains(request.method());
    Asked {
        is_change,
        needs_admin: match needs {
            Needs::AdminToChange => is_change,
            Needs::Anybody => false,
            Needs::Admin => true,
        },
        is_from_our_page: origin.is_some_and(|it| *it == *sign_in.page.origin()),
    }
}

/// Whether a person opened an address, and no script.
fn is_navigation(request: &Request) -> bool {
    let accept = request.headers().get(header::ACCEPT);
    let accept = accept.and_then(|accept| accept.to_str().ok());
    accept.is_some_and(|accept| accept.contains("text/html"))
}

/// No other page may show it in a frame, where a person could click without knowing on what. No browser keeps it.
fn not_for_others(answer: Response) -> Response {
    let headers = [
        (header::CONTENT_SECURITY_POLICY, "frame-ancestors 'none'"),
        (header::CACHE_CONTROL, "no-store"),
    ];
    (headers, answer).into_response()
}

async fn sign_in_page(State(sign_in): App, jar: CookieJar) -> (CookieJar, Html<&'static str>) {
    let (_, jar) = browser(&sign_in, jar);
    (jar, Html(SIGN_IN_PAGE))
}

async fn ways(State(sign_in): App) -> Result<Json<Value>, SignInError> {
    let providers = sign_in.providers.enabled().await?;
    let elsewhere = providers.iter().filter_map(|provider| match provider {
        Provider::Elsewhere(_) => Some(json!({ "id": provider.id(), "name": provider.name() })),
        Provider::Form(_) => None,
    });
    let refusals = Refusal::ALL.map(|refusal| (refusal.code(), json!(refusal.to_string())));
    Ok(Json(json!({
        "elsewhere": elsewhere.collect::<Vec<_>>(),
        "refusals": Value::Object(refusals.map(|(code, text)| (code.to_owned(), text)).into_iter().collect()),
    })))
}

async fn sign_in_with_form(
    State(sign_in): App,
    Path(provider_id): Path<String>,
    jar: CookieJar,
    Json(fields): Json<Fields>,
) -> Result<(CookieJar, StatusCode), SignInError> {
    let (browser, jar) = browser(&sign_in, jar);
    let secret = sign_in.with_form(&provider_id, &fields, &browser).await?;
    Ok((
        jar.add(session_cookie(&sign_in, secret)),
        StatusCode::NO_CONTENT,
    ))
}

async fn accept_link(
    State(sign_in): App,
    jar: CookieJar,
    Json(acceptance): Json<Acceptance>,
) -> Result<(CookieJar, StatusCode), SignInError> {
    let (browser, jar) = browser(&sign_in, jar);
    let secret = sign_in.accept(acceptance, &browser).await?;
    Ok((
        jar.add(session_cookie(&sign_in, secret)),
        StatusCode::NO_CONTENT,
    ))
}

async fn start_elsewhere(
    State(sign_in): App,
    Path(provider_id): Path<String>,
    jar: CookieJar,
) -> Result<(CookieJar, Json<Value>), SignInError> {
    let (browser, jar) = browser(&sign_in, jar);
    let address = sign_in.start_elsewhere(&provider_id, &browser).await?;
    Ok((jar, Json(json!({ "go_to": address }))))
}

async fn finish_elsewhere(
    State(sign_in): App,
    Path(provider_id): Path<String>,
    Query(fields): Query<Fields>,
    jar: CookieJar,
) -> Result<(CookieJar, Redirect), SignInError> {
    let (browser, jar) = browser(&sign_in, jar);
    match sign_in
        .finish_elsewhere(&provider_id, &fields, &browser)
        .await
    {
        Ok(secret) => Ok((
            jar.add(session_cookie(&sign_in, secret)),
            Redirect::to(HOME),
        )),
        Err(SignInError::Refused(refusal)) => {
            let page = format!("/sign-in#refused={}", refusal.code());
            Ok((jar, Redirect::to(&page)))
        }
        Err(error) => Err(error),
    }
}

async fn me(person: Person) -> Json<Value> {
    Json(json!({ "name": person.name(), "role": person.role() }))
}

async fn sign_out(
    State(sign_in): App,
    jar: CookieJar,
) -> Result<(CookieJar, StatusCode), SignInError> {
    let name = sign_in.session_cookie_name();
    if let Some(session) = jar.get(name) {
        sign_in.sign_out(session.value()).await?;
    }
    let gone = cookie(&sign_in, name, String::new());
    Ok((jar.remove(gone), StatusCode::NO_CONTENT))
}

async fn show_accounts(State(sign_in): App) -> Result<Json<Vec<Account>>, SignInError> {
    Ok(Json(sign_in.accounts().await?))
}

#[derive(Deserialize)]
struct NewAccount {
    name: String,
    role: Role,
}

async fn add_account(
    State(sign_in): App,
    person: Person,
    Json(new): Json<NewAccount>,
) -> Result<Json<Value>, SignInError> {
    let editor = person.editor(&*sign_in.services.kv, &*sign_in.services.clock);
    let link = sign_in
        .add_account(&editor, &name(new.name)?, new.role)
        .await?;
    Ok(Json(json!({ "link": link })))
}

async fn new_password(
    State(sign_in): App,
    Path(account): Path<String>,
) -> Result<Json<Value>, SignInError> {
    let link = sign_in.new_password_link(&name(account)?).await?;
    Ok(Json(json!({ "link": link })))
}

async fn enable_account(
    State(sign_in): App,
    person: Person,
    Path(account): Path<String>,
    Json(is_enabled): Json<bool>,
) -> Result<StatusCode, SignInError> {
    sign_in
        .enable_account(&person, &name(account)?, is_enabled)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn change_role(
    State(sign_in): App,
    person: Person,
    Path(account): Path<String>,
    Json(role): Json<Role>,
) -> Result<StatusCode, SignInError> {
    sign_in.change_role(&person, &name(account)?, role).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn show_providers(State(sign_in): App) -> Result<Json<Value>, SignInError> {
    let providers = sign_in_providers(&*sign_in.services.kv).await?;
    let shown = providers.iter().map(|it| {
        let id = it.provider_id.as_str();
        json!({
            "provider_id": id,
            "name": it.name,
            "issuer": it.issuer,
            "access": it.access,
            "groups_claim": it.groups_claim,
            "is_enabled": it.is_enabled,
            "return_address": sign_in.page.at(&format!("/sign-in/{id}/back")),
            "scim_address": it.scim.as_ref().map(|_| sign_in.scim_address(id)),
        })
    });
    Ok(Json(shown.collect()))
}

async fn enable_provider(
    State(sign_in): App,
    person: Person,
    Path(provider_id): Path<Id>,
    Json(is_enabled): Json<bool>,
) -> Result<StatusCode, SignInError> {
    let change = ProviderChange::Enabled(is_enabled);
    sign_in
        .change_provider(&person, &provider_id, change)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn change_access(
    State(sign_in): App,
    person: Person,
    Path(provider_id): Path<Id>,
    Json(access): Json<Access>,
) -> Result<StatusCode, SignInError> {
    let change = ProviderChange::Access(access);
    sign_in
        .change_provider(&person, &provider_id, change)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn start_scim(
    State(sign_in): App,
    person: Person,
    Path(provider_id): Path<Id>,
) -> Result<Json<Value>, SignInError> {
    let token = sign_in.start_scim(&person, &provider_id).await?;
    let address = sign_in.scim_address(provider_id.as_str());
    Ok(Json(json!({ "scim_address": address, "token": token })))
}

async fn stop_scim(
    State(sign_in): App,
    person: Person,
    Path(provider_id): Path<Id>,
) -> Result<StatusCode, SignInError> {
    let change = ProviderChange::Scim(None);
    sign_in
        .change_provider(&person, &provider_id, change)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn name(text: String) -> Result<AccountName, SignInError> {
    AccountName::try_from(text).map_err(|error| SignInError::NotPossible(error.to_string()))
}

/// Gives the browser a name, unless it has one.
fn browser(sign_in: &SignIn, jar: CookieJar) -> (Browser, CookieJar) {
    let name = match sign_in.page.is_encrypted() {
        true => "__Host-browser",
        false => "browser",
    };
    if let Some(known) = jar.get(name) {
        return (Browser::from_cookie(known.value()), jar);
    }
    let browser = Browser::new();
    let mut cookie = cookie(sign_in, name, browser.cookie().to_owned());
    cookie.make_permanent();
    (browser, jar.add(cookie))
}

fn session_cookie(sign_in: &SignIn, secret: String) -> Cookie<'static> {
    cookie(sign_in, sign_in.session_cookie_name(), secret)
}

fn cookie(sign_in: &SignIn, name: &'static str, value: String) -> Cookie<'static> {
    Cookie::build((name, value))
        .path("/")
        .http_only(true)
        .secure(sign_in.page.is_encrypted())
        // Not strict, because a person comes back from an identity provider, or with a link in an alert.
        .same_site(SameSite::Lax)
        .build()
}

impl IntoResponse for SignInError {
    fn into_response(self) -> Response {
        let status = match &self {
            Self::NoSession | Self::WrongPassword => StatusCode::UNAUTHORIZED,
            Self::ForeignPage | Self::AdminsOnly | Self::Refused(_) => StatusCode::FORBIDDEN,
            Self::TooManyTries => StatusCode::TOO_MANY_REQUESTS,
            Self::NotPossible(_) => StatusCode::BAD_REQUEST,
            Self::Busy | Self::Program(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::Interface(error) => match error.kind {
                ErrorKind::NotFound => StatusCode::NOT_FOUND,
                ErrorKind::Conflict => StatusCode::CONFLICT,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            },
        };
        if status.is_server_error() {
            tracing::error!(error = %self, "a request was not answered");
        }
        (status, Json(json!({ "error": self.to_string() }))).into_response()
    }
}

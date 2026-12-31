//! An identity provider on this machine. It signs real tokens, and can make each mistake that a real one must not.
//! It builds them by hand, so that no library checks its own work.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use base64::Engine;
use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD};
use getrandom::rand_core::UnwrapErr;
use rsa::pkcs1v15::SigningKey;
use rsa::signature::{SignatureEncoding, Signer};
use rsa::traits::PublicKeyParts;
use rsa::{PrivateKey, PublicKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use url::Url;

pub const CLIENT_ID: &str = "the-siem";
pub const CLIENT_SECRET: &str = "made-up-client-secret";

static KEY: LazyLock<PrivateKey> = LazyLock::new(new_key);
static KEY_OF_SOMEBODY_ELSE: LazyLock<PrivateKey> = LazyLock::new(new_key);

fn new_key() -> PrivateKey {
    PrivateKey::new(&mut UnwrapErr(getrandom::SysRng), 2048).unwrap()
}

/// What the provider puts into a token, and how it signs it.
pub struct Token {
    pub header: Value,
    pub claims: Value,
    pub is_signed_by_somebody_else: bool,
}

struct Approved {
    token: Token,
    challenge: String,
    return_address: String,
}

#[derive(Default)]
struct Provider {
    issuer: String,
    approved: Mutex<HashMap<String, Approved>>,
    /// What the next answers to a refresh token say. Each token works once.
    refreshable: Mutex<HashMap<String, Token>>,
    behavior: Mutex<Behavior>,
    times_asked_again: AtomicUsize,
}

/// What a real provider can do differently.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Behavior {
    #[default]
    Usual,
    /// It knows no scope for refresh tokens, but another way to ask for them.
    LikeGoogle,
    NoRefreshTokens,
    /// It answers a refresh token with an error of its own.
    Broken,
    /// A second answer contains no ID token.
    BriefAnswers,
}

pub struct FakeProvider(Arc<Provider>);

impl FakeProvider {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let provider = Arc::new(Provider {
            issuer: format!("http://{}", listener.local_addr().unwrap()),
            ..Provider::default()
        });
        let router = Router::new()
            .route("/.well-known/openid-configuration", get(configuration))
            .route("/keys", get(keys))
            .route("/token", post(exchange))
            .with_state(provider.clone());
        tokio::spawn(async move { axum::serve(listener, router).await });
        Self(provider)
    }

    pub fn issuer(&self) -> &str {
        &self.0.issuer
    }

    pub fn behave(&self, behavior: Behavior) {
        *self.0.behavior.lock().unwrap() = behavior;
    }

    /// Somebody closes the account of everybody at the provider.
    pub fn remove_everybody(&self) {
        self.0.refreshable.lock().unwrap().clear();
    }

    /// Changes what the provider says about people who came from here before.
    pub fn change_everybody(&self, change: impl Fn(&mut Token)) {
        let mut refreshable = self.0.refreshable.lock().unwrap();
        refreshable.values_mut().for_each(change);
    }

    pub fn refresh_tokens(&self) -> Vec<String> {
        self.0.refreshable.lock().unwrap().keys().cloned().collect()
    }

    pub fn times_asked_again(&self) -> usize {
        self.0.times_asked_again.load(Ordering::SeqCst)
    }

    /// The person agrees to what the browser was sent here for. `change` can falsify the token. Returns where the
    /// browser goes back to, without the host.
    pub fn approve(&self, asked: &str, change: impl FnOnce(&mut Token)) -> String {
        let asked: Url = asked.parse().unwrap();
        assert_eq!(asked.path(), "/authorize");
        let asked: HashMap<_, _> = asked.query_pairs().into_owned().collect();
        assert_eq!(asked["response_type"], "code");
        assert_eq!(asked["client_id"], CLIENT_ID);
        assert_eq!(asked["code_challenge_method"], "S256");
        match *self.0.behavior.lock().unwrap() {
            Behavior::LikeGoogle => {
                assert_eq!(asked["scope"], "openid email");
                assert_eq!(asked["access_type"], "offline");
                assert_eq!(asked["prompt"], "consent");
            }
            _ => assert_eq!(asked["scope"], "openid email offline_access"),
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut token = Token {
            header: json!({ "alg": "RS256", "kid": "k1", "typ": "JWT" }),
            claims: json!({
                "iss": self.0.issuer, "aud": CLIENT_ID, "sub": "person-1",
                "iat": now, "exp": now + 300, "nonce": asked["nonce"],
                "email": "Kim@Example.com", "email_verified": true,
            }),
            is_signed_by_somebody_else: false,
        };
        change(&mut token);
        let mut approved = self.0.approved.lock().unwrap();
        let code = format!("code-{}", approved.len());
        let return_address = asked["redirect_uri"].clone();
        let mut back: Url = return_address.parse().unwrap();
        back.query_pairs_mut()
            .append_pair("code", &code)
            .append_pair("state", &asked["state"])
            .append_pair("iss", &self.0.issuer);
        let challenge = asked["code_challenge"].clone();
        let approval = Approved {
            token,
            challenge,
            return_address,
        };
        approved.insert(code, approval);
        format!("{}?{}", back.path(), back.query().unwrap())
    }
}

type App = State<Arc<Provider>>;

async fn configuration(State(provider): App) -> Json<Value> {
    let issuer = &provider.issuer;
    let scopes = match *provider.behavior.lock().unwrap() {
        Behavior::LikeGoogle => json!(["openid", "email"]),
        _ => json!(["openid", "email", "offline_access"]),
    };
    Json(json!({
        "scopes_supported": scopes,
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/keys"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
    }))
}

async fn keys() -> Json<Value> {
    let key = PublicKey::from(&*KEY);
    let number = |bytes: Box<[u8]>| BASE64_URL_SAFE_NO_PAD.encode(bytes);
    Json(json!({ "keys": [{
        "kty": "RSA", "use": "sig", "alg": "RS256", "kid": "k1",
        "n": number(key.n_bytes()),
        "e": number(key.e_bytes()),
    }] }))
}

/// Like a real provider, it gives a token only once, and only to whoever knows the secrets.
async fn exchange(
    State(provider): App,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let refuse = |status, error: &str| Err((status, Json(json!({ "error": error }))));
    let credential = BASE64_STANDARD.encode(format!("{CLIENT_ID}:{CLIENT_SECRET}"));
    if headers[header::AUTHORIZATION] != format!("Basic {credential}") {
        return refuse(StatusCode::UNAUTHORIZED, "invalid_client");
    }
    let behavior = *provider.behavior.lock().unwrap();
    if form["grant_type"] == "refresh_token" {
        provider.times_asked_again.fetch_add(1, Ordering::SeqCst);
        // Long enough for other requests of the same browser.
        tokio::time::sleep(Duration::from_millis(50)).await;
        if behavior == Behavior::Broken {
            return refuse(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
        }
        let known = provider
            .refreshable
            .lock()
            .unwrap()
            .remove(&form["refresh_token"]);
        return match known {
            Some(token) => Ok(Json(provider.answer(token, behavior, true))),
            None => refuse(StatusCode::BAD_REQUEST, "invalid_grant"),
        };
    }
    let approved = provider.approved.lock().unwrap().remove(&form["code"]);
    let Some(approved) = approved else {
        return refuse(StatusCode::BAD_REQUEST, "invalid_grant");
    };
    let challenge = BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(&form["code_verifier"]));
    if challenge != approved.challenge || form["redirect_uri"] != approved.return_address {
        return refuse(StatusCode::BAD_REQUEST, "invalid_grant");
    }
    Ok(Json(provider.answer(approved.token, behavior, false)))
}

impl Provider {
    fn answer(&self, mut token: Token, behavior: Behavior, is_again: bool) -> Value {
        let mut answer = json!({ "access_token": "made-up", "token_type": "Bearer" });
        if !(is_again && behavior == Behavior::BriefAnswers) {
            answer["id_token"] = json!(sign(&token));
        }
        if behavior != Behavior::NoRefreshTokens {
            if let Some(claims) = token.claims.as_object_mut() {
                claims.remove("nonce");
            }
            let refresh_token = uuid::Uuid::new_v4().to_string();
            answer["refresh_token"] = json!(refresh_token);
            let mut refreshable = self.refreshable.lock().unwrap();
            refreshable.insert(refresh_token, token);
        }
        answer
    }
}

fn sign(token: &Token) -> String {
    let part = |value: &Value| BASE64_URL_SAFE_NO_PAD.encode(value.to_string());
    let signed = format!("{}.{}", part(&token.header), part(&token.claims));
    let key = match token.is_signed_by_somebody_else {
        true => &*KEY_OF_SOMEBODY_ELSE,
        false => &*KEY,
    };
    let signature = SigningKey::<Sha256>::new(key.clone()).sign(signed.as_bytes());
    let signature = BASE64_URL_SAFE_NO_PAD.encode(signature.to_bytes());
    format!("{signed}.{signature}")
}

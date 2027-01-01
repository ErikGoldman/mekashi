//! A page behind the sign-in, and browsers that use it.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use axum::routing::get;
use decision_programs::{ProgramClient, built_programs};
use serde_json::{Value, json};
use siem_contracts::interfaces::Kv;
use siem_contracts::own_logs::{OwnLog, UNSENT_LOGS};
use siem_contracts::settings::all_records;
use siem_contracts::testing::{ManualClock, MemoryKv, MemorySecrets};
use sign_in::{PageAddress, Pages, Person, SignIn, SignInServices, protect};
use tower::ServiceExt;

pub const PAGE: &str = "http://127.0.0.1:4600";
pub const PASSWORD: &str = "correct horse battery";
pub const MINUTE_MS: i64 = 60 * 1000;
const TIME_LIMIT: Duration = Duration::from_secs(10);

pub struct Site {
    pub sign_in: Arc<SignIn>,
    pub kv: Arc<MemoryKv>,
    pub clock: Arc<ManualClock>,
    pub secrets: Arc<MemorySecrets>,
    pub router: Router,
}

pub struct Answer {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Value,
}

impl Answer {
    pub fn location(&self) -> &str {
        self.headers[header::LOCATION].to_str().unwrap()
    }
}

impl Site {
    pub fn new() -> Self {
        Self::at(PAGE)
    }

    pub fn at(address: &str) -> Self {
        let start = "2026-01-15T10:00:00.000Z".parse().unwrap();
        let clock = Arc::new(ManualClock::starting_at(&start));
        let kv = Arc::new(MemoryKv::new(clock.clone()));
        let secrets = Arc::new(MemorySecrets::default());
        let sign_in = sign_in(address, kv.clone(), clock.clone(), secrets.clone());
        Self {
            router: page_behind(sign_in.clone()),
            sign_in,
            kv,
            clock,
            secrets,
        }
    }

    /// The same page in a process that stops at a bad moment. `kv` has what the page had until then.
    pub fn in_another_process(&self, kv: Arc<dyn Kv>) -> Self {
        let sign_in = sign_in(PAGE, kv, self.clock.clone(), self.secrets.clone());
        Self {
            router: page_behind(sign_in.clone()),
            sign_in,
            kv: self.kv.clone(),
            clock: self.clock.clone(),
            secrets: self.secrets.clone(),
        }
    }

    /// From the oldest to the newest.
    pub async fn audit_logs(&self) -> Vec<Value> {
        let logs: Vec<OwnLog> = all_records(&*self.kv, UNSENT_LOGS).await.unwrap();
        let body = |log: &OwnLog| serde_json::from_slice(&log.body()).unwrap();
        logs.iter().map(body).collect()
    }

    pub fn browser(&self) -> Browser<'_> {
        Browser {
            site: self,
            origin: Some(PAGE.to_owned()),
            cookies: BTreeMap::new(),
        }
    }

    /// The code in the link for the first account.
    pub async fn first_code(&self) -> String {
        let link = self.sign_in.first_account_link().await.unwrap();
        code(&link.expect("there is an account already"))
    }

    /// The browser of the first person, who is signed in.
    pub async fn with_first_person(&self, name: &str) -> Browser<'_> {
        let mut browser = self.browser();
        let code = self.first_code().await;
        let chosen = json!({ "code": code, "name": name, "password": PASSWORD });
        let answer = browser.post("/sign-in/link", chosen).await;
        assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.body);
        browser
    }
}

fn sign_in(
    address: &str,
    kv: Arc<dyn Kv>,
    clock: Arc<ManualClock>,
    secrets: Arc<MemorySecrets>,
) -> Arc<SignIn> {
    let programs = built_programs();
    let services = SignInServices {
        kv,
        clock,
        secrets,
        session_check: Arc::new(ProgramClient::of_decision(&programs, TIME_LIMIT)),
        one_time_code: Arc::new(ProgramClient::of_decision(&programs, TIME_LIMIT)),
    };
    let page = PageAddress::new(address).unwrap();
    Arc::new(SignIn::new(services, page))
}

fn page_behind(sign_in: Arc<SignIn>) -> Router {
    let who = |person: Person| async move { person.name().to_string() };
    let pages = Pages {
        usual: Router::new()
            .route("/", get(who))
            .route("/api/thing", get(who).post(who)),
        for_analysts: Router::new().route("/api/search", get(who).post(who)),
        for_admins: Router::new().route("/api/secret-thing", get(who).post(who)),
    };
    protect(pages, sign_in)
}

/// The secret in a link to the sign-in page.
pub fn code(link: &str) -> String {
    link.split_once('=').unwrap().1.to_owned()
}

/// Keeps cookies like a real one.
#[derive(Clone)]
pub struct Browser<'a> {
    site: &'a Site,
    /// The page that it says it is on.
    pub origin: Option<String>,
    pub cookies: BTreeMap<String, String>,
}

impl Browser<'_> {
    pub async fn get(&mut self, path: &str) -> Answer {
        self.send(Method::GET, path, None).await
    }

    pub async fn post(&mut self, path: &str, body: Value) -> Answer {
        self.send(Method::POST, path, Some(body)).await
    }

    pub async fn delete(&mut self, path: &str) -> Answer {
        self.send(Method::DELETE, path, None).await
    }

    pub async fn sign_in(&mut self, name: &str, password: &str) -> StatusCode {
        let fields = json!({ "name": name, "password": password });
        self.post("/sign-in/password", fields).await.status
    }

    /// The name of whoever is signed in.
    pub async fn who(&mut self) -> Option<String> {
        let answer = self.get("/api/me").await;
        match answer.status {
            StatusCode::OK => Some(answer.body["name"].as_str().unwrap().to_owned()),
            status => {
                assert_eq!(status, StatusCode::UNAUTHORIZED);
                None
            }
        }
    }

    async fn send(&mut self, method: Method, path: &str, body: Option<Value>) -> Answer {
        let mut request = Request::builder().method(&method).uri(path);
        if let Some(origin) = self.origin.as_ref().filter(|_| method != Method::GET) {
            request = request.header(header::ORIGIN, origin);
        }
        let cookies: Vec<_> = self
            .cookies
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        request = request.header(header::COOKIE, cookies.join("; "));
        let body = match body {
            Some(body) => {
                request = request.header(header::CONTENT_TYPE, "application/json");
                Body::from(body.to_string())
            }
            None => Body::empty(),
        };
        let sent = self
            .site
            .router
            .clone()
            .oneshot(request.body(body).unwrap());
        let (head, body) = sent.await.unwrap().into_parts();
        for cookie in head.headers.get_all(header::SET_COOKIE) {
            let (pair, _) = cookie.to_str().unwrap().split_once(';').unwrap();
            let (name, value) = pair.split_once('=').unwrap();
            match value {
                "" => self.cookies.remove(name),
                _ => self.cookies.insert(name.to_owned(), value.to_owned()),
            };
        }
        let body = to_bytes(body, usize::MAX).await.unwrap();
        Answer {
            status: head.status,
            headers: head.headers,
            body: serde_json::from_slice(&body)
                .unwrap_or_else(|_| String::from_utf8_lossy(&body).into()),
        }
    }
}

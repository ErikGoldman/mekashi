//! How long somebody stays signed in, and which requests pass.

use axum::http::{Method, Request, StatusCode, header};
use serde_json::json;
use siem_contracts::interfaces::Kv;
use tower::ServiceExt;

use crate::site::{MINUTE_MS, PAGE, PASSWORD, Site};

#[tokio::test]
async fn nothing_answers_without_a_session() {
    let site = Site::new();
    for path in [
        "/",
        "/api/thing",
        "/api/me",
        "/api/accounts",
        "/api/no-such-route",
        "/x",
    ] {
        let mut stranger = site.browser();
        assert_eq!(
            stranger.get(path).await.status,
            StatusCode::UNAUTHORIZED,
            "{path}"
        );
        let changed = stranger.post(path, json!({})).await;
        assert_eq!(changed.status, StatusCode::UNAUTHORIZED, "{path}");
        stranger.cookies.insert("session".into(), "made-up".into());
        assert_eq!(
            stranger.get(path).await.status,
            StatusCode::UNAUTHORIZED,
            "{path}"
        );
    }
}

#[tokio::test]
async fn a_person_who_opens_the_page_is_sent_to_the_right_sign_in() {
    let site = Site::new();
    let open = Request::get("/")
        .header(header::HOST, "localhost:4600")
        .header(header::ACCEPT, "text/html,application/xhtml+xml")
        .body(axum::body::Body::empty())
        .unwrap();
    let answer = site.router.clone().oneshot(open).await.unwrap();
    assert_eq!(answer.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        answer.headers()[header::LOCATION],
        format!("{PAGE}/sign-in")
    );
}

#[tokio::test]
async fn a_session_ends_after_an_hour_without_use() {
    let site = Site::new();
    let mut alex = site.with_first_person("alex").await;
    for _ in 0..3 {
        site.clock.advance_ms(59 * MINUTE_MS);
        assert!(alex.who().await.is_some());
    }
    site.clock.advance_ms(60 * MINUTE_MS);
    assert_eq!(alex.who().await, None);
}

#[tokio::test]
async fn a_session_ends_after_twelve_hours_however_much_it_is_used() {
    let site = Site::new();
    let mut alex = site.with_first_person("alex").await;
    for minutes in (10..720).step_by(10) {
        site.clock.advance_ms(10 * MINUTE_MS);
        assert!(alex.who().await.is_some(), "after {minutes} minutes");
    }
    site.clock.advance_ms(10 * MINUTE_MS);
    assert_eq!(alex.who().await, None);
}

#[tokio::test]
async fn whoever_signs_out_ends_the_session_also_for_a_thief() {
    let site = Site::new();
    let mut alex = site.with_first_person("alex").await;
    let mut thief = alex.clone();
    assert!(thief.who().await.is_some());
    let answer = alex.post("/api/sign-out", json!(null)).await;
    assert_eq!(answer.status, StatusCode::NO_CONTENT);
    assert!(!alex.cookies.contains_key("session"));
    assert_eq!(thief.who().await, None);
}

#[tokio::test]
async fn no_other_page_can_change_anything() {
    let site = Site::new();
    let mut alex = site.with_first_person("alex").await;
    assert_eq!(
        alex.post("/api/thing", json!({})).await.status,
        StatusCode::OK
    );
    let others = [
        "https://evil.example",
        "http://127.0.0.1:4601",
        "http://localhost:4600",
        "null",
    ];
    for origin in others.map(Some).into_iter().chain([None]) {
        alex.origin = origin.map(str::to_owned);
        let changes = [
            "/api/thing",
            "/api/sign-out",
            "/sign-in/password",
            "/sign-in/link",
        ];
        for path in changes {
            let fields = json!({ "name": "alex", "password": PASSWORD });
            let answer = alex.post(path, fields).await;
            assert_eq!(answer.status, StatusCode::FORBIDDEN, "{origin:?} {path}");
        }
    }
    assert_eq!(alex.get("/api/thing").await.status, StatusCode::OK);
}

#[tokio::test]
async fn cookies_are_hidden_from_scripts_and_from_other_places() {
    for (address, is_encrypted) in [(PAGE, false), ("https://siem.example", true)] {
        let site = Site::at(address);
        let mut browser = site.browser();
        browser.origin = Some(address.to_owned());
        let first = site.first_code().await;
        let chosen = json!({ "code": first, "name": "alex", "password": PASSWORD });
        let answer = browser.post("/sign-in/link", chosen).await;
        let cookies: Vec<_> = answer.headers.get_all(header::SET_COOKIE).iter().collect();
        assert_eq!(cookies.len(), 2);
        for cookie in cookies {
            let cookie = cookie.to_str().unwrap();
            assert!(
                cookie.contains("HttpOnly") && cookie.contains("SameSite=Lax"),
                "{cookie}"
            );
            assert!(
                cookie.contains("Path=/") && !cookie.contains("Domain"),
                "{cookie}"
            );
            assert_eq!(cookie.contains("Secure"), is_encrypted, "{cookie}");
            assert_eq!(cookie.starts_with("__Host-"), is_encrypted, "{cookie}");
        }
        assert!(browser.who().await.is_some());
    }
}

#[test]
fn an_address_without_encryption_is_refused() {
    assert!(sign_in::PageAddress::new("http://siem.example").is_err());
}

#[tokio::test]
async fn whoever_reads_the_database_cannot_sign_in() {
    let site = Site::new();
    let alex = site.with_first_person("alex").await;
    let secret = &alex.cookies["session"];
    let sessions = site
        .kv
        .query("session", "", None, 10)
        .await
        .unwrap()
        .records;
    assert_eq!(sessions.len(), 1);
    assert!(!sessions[0].key.sort.contains(secret) && !sessions[0].value.contains(secret));
    let mut thief = site.browser();
    thief
        .cookies
        .insert("session".into(), sessions[0].key.sort.clone());
    assert_eq!(thief.who().await, None);
}

#[tokio::test]
async fn other_methods_are_changes_too() {
    let site = Site::new();
    let alex = site.with_first_person("alex").await;
    for method in [Method::PUT, Method::DELETE, Method::PATCH] {
        let request = Request::builder()
            .method(&method)
            .uri("/api/thing")
            .header(
                header::COOKIE,
                format!("session={}", alex.cookies["session"]),
            )
            .body(axum::body::Body::empty())
            .unwrap();
        let answer = site.router.clone().oneshot(request).await.unwrap();
        assert_eq!(answer.status(), StatusCode::FORBIDDEN, "{method}");
    }
}

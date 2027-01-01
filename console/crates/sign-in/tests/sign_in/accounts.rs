//! The first account, links for others, passwords, and accounts that are disabled.

use axum::http::StatusCode;
use futures::future::join_all;
use serde_json::json;

use crate::site::{Browser, MINUTE_MS, PASSWORD, Site, code};

const DAY_MS: i64 = 24 * 60 * MINUTE_MS;
const OTHER_PASSWORD: &str = "another long password";

/// Adds an account, and returns the code with which its owner chooses a password.
async fn invite(admin: &mut Browser<'_>, name: &str) -> String {
    let answer = admin
        .post("/api/accounts", json!({ "name": name, "role": "admin" }))
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    code(answer.body["link"].as_str().unwrap())
}

async fn accept(browser: &mut Browser<'_>, code: &str, password: &str) -> StatusCode {
    let chosen = json!({ "code": code, "password": password });
    browser.post("/sign-in/link", chosen).await.status
}

#[tokio::test]
async fn the_first_account_needs_the_code_that_the_server_printed() {
    let site = Site::new();
    let mut stranger = site.browser();
    let guess = json!({ "code": "guess", "name": "mallory", "password": PASSWORD });
    let refused = stranger.post("/sign-in/link", guess).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(stranger.who().await, None);

    let mut alex = site.with_first_person("Alex").await;
    assert_eq!(alex.who().await.as_deref(), Some("alex"));
    assert!(site.sign_in.first_account_link().await.unwrap().is_none());
}

#[tokio::test]
async fn only_one_of_many_gets_the_first_account() {
    let site = Site::new();
    let first = site.first_code().await;
    let tries = (0..8).map(|person| {
        let (mut browser, first) = (site.browser(), first.clone());
        async move {
            let name = format!("person-{person}");
            let chosen = json!({ "code": first, "name": name, "password": PASSWORD });
            browser.post("/sign-in/link", chosen).await.status
        }
    });
    let mut answers = join_all(tries).await;
    answers.sort();
    let expected = [vec![StatusCode::NO_CONTENT], vec![StatusCode::FORBIDDEN; 7]];
    assert_eq!(answers, expected.concat());
    assert_eq!(site.sign_in.accounts().await.unwrap().len(), 1);
}

#[tokio::test]
async fn an_older_first_code_is_worth_nothing_once_there_is_an_account() {
    let site = Site::new();
    let older = site.first_code().await;
    site.with_first_person("alex").await;
    let chosen = json!({ "code": older, "name": "mallory", "password": PASSWORD });
    let answer = site.browser().post("/sign-in/link", chosen).await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert_eq!(site.sign_in.accounts().await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_mistake_does_not_use_up_a_link() {
    let site = Site::new();
    let first = site.first_code().await;
    let mut browser = site.browser();
    for (name, password) in [("alex", "short"), ("a b", PASSWORD), ("", PASSWORD)] {
        let chosen = json!({ "code": first, "name": name, "password": password });
        let answer = browser.post("/sign-in/link", chosen).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{name} {password}");
    }
    let chosen = json!({ "code": first, "name": "alex", "password": PASSWORD });
    let answer = browser.post("/sign-in/link", chosen).await;
    assert_eq!(answer.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn a_link_works_once_and_for_a_day() {
    let site = Site::new();
    let mut alex = site.with_first_person("alex").await;
    let sam = invite(&mut alex, "sam").await;
    let mut browser = site.browser();
    assert_eq!(
        accept(&mut browser, &sam, PASSWORD).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(browser.who().await.as_deref(), Some("sam"));
    let again = accept(&mut site.browser(), &sam, OTHER_PASSWORD).await;
    assert_eq!(again, StatusCode::FORBIDDEN);
    assert_eq!(
        site.browser().sign_in("sam", PASSWORD).await,
        StatusCode::NO_CONTENT
    );

    let kim = invite(&mut alex, "kim").await;
    site.clock.advance_ms(DAY_MS);
    let late = accept(&mut site.browser(), &kim, PASSWORD).await;
    assert_eq!(late, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_name_that_is_taken_is_refused() {
    let site = Site::new();
    let mut alex = site.with_first_person("alex").await;
    let again = alex
        .post(
            "/api/accounts",
            json!({ "name": "ALEX", "role": "analyst" }),
        )
        .await;
    assert_eq!(again.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn a_new_password_ends_all_sessions_and_other_links() {
    let site = Site::new();
    let mut alex = site.with_first_person("alex").await;
    let mut links = Vec::new();
    for _ in 0..2 {
        let answer = alex.post("/api/accounts/alex/password", json!(null)).await;
        links.push(code(answer.body["link"].as_str().unwrap()));
    }
    let mut elsewhere = site.browser();
    assert_eq!(
        accept(&mut elsewhere, &links[0], OTHER_PASSWORD).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(alex.who().await, None);
    assert_eq!(elsewhere.who().await.as_deref(), Some("alex"));
    let other_link = accept(&mut site.browser(), &links[1], PASSWORD).await;
    assert_eq!(other_link, StatusCode::FORBIDDEN);
    let mut browser = site.browser();
    assert_eq!(
        browser.sign_in("alex", PASSWORD).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        browser.sign_in("alex", OTHER_PASSWORD).await,
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn a_disabled_account_is_out_at_once_and_its_sessions_never_come_back() {
    let site = Site::new();
    let mut alex = site.with_first_person("alex").await;
    let code = invite(&mut alex, "sam").await;
    let mut sam = site.browser();
    accept(&mut sam, &code, PASSWORD).await;
    let link = alex.post("/api/accounts/sam/password", json!(null)).await;
    let link = link.body["link"].as_str().unwrap().to_owned();

    let disabled = alex.post("/api/accounts/sam/enabled", json!(false)).await;
    assert_eq!(disabled.status, StatusCode::NO_CONTENT);
    assert_eq!(sam.who().await, None);
    assert_eq!(
        site.browser().sign_in("sam", PASSWORD).await,
        StatusCode::UNAUTHORIZED
    );
    let with_link = accept(&mut site.browser(), &crate::site::code(&link), PASSWORD).await;
    assert_eq!(with_link, StatusCode::FORBIDDEN);

    alex.post("/api/accounts/sam/enabled", json!(true)).await;
    assert_eq!(sam.who().await, None, "an old session came back");
    assert_eq!(sam.sign_in("sam", PASSWORD).await, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn nobody_can_disable_their_own_account() {
    let site = Site::new();
    let mut alex = site.with_first_person("alex").await;
    let answer = alex.post("/api/accounts/alex/enabled", json!(false)).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert_eq!(alex.who().await.as_deref(), Some("alex"));
}

#[tokio::test]
async fn the_history_names_the_person_and_holds_no_password() {
    let site = Site::new();
    let mut alex = site.with_first_person("alex").await;
    invite(&mut alex, "sam").await;
    site.clock.advance_ms(1);
    alex.post("/api/accounts/sam/enabled", json!(false)).await;
    let changes = siem_contracts::setting_changes(&*site.kv).await.unwrap();
    let last = changes.last().unwrap();
    assert_eq!(*last.changed_by, *"alex");
    assert_eq!(last.new_value["is_enabled"], false);
    let text = serde_json::to_string(&changes).unwrap();
    assert!(
        !text.contains("argon2") && !text.contains(PASSWORD),
        "{text}"
    );
}

#[tokio::test]
async fn a_wrong_password_and_an_unknown_name_get_the_same_answer() {
    let site = Site::new();
    site.with_first_person("alex").await;
    let mut answers = Vec::new();
    for name in ["alex", "nobody", "not a name", ""] {
        let fields = json!({ "name": name, "password": "a wrong password" });
        let answer = site.browser().post("/sign-in/password", fields).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
        answers.push(answer.body);
    }
    answers.dedup();
    assert_eq!(answers.len(), 1, "{answers:?}");
}

#[tokio::test]
async fn a_stranger_who_tries_passwords_does_not_keep_the_person_out() {
    let site = Site::new();
    let mut alex = site.with_first_person("alex").await;
    // At the same moment, so that the count must come before the check.
    let tries = (0..20).map(|_| {
        let mut stranger = site.browser();
        async move { stranger.sign_in("alex", "a wrong password").await }
    });
    let answers = join_all(tries).await;
    let checked = answers.iter().filter(|it| **it == StatusCode::UNAUTHORIZED);
    assert!(checked.count() <= 10, "{answers:?}");
    let mut stranger = site.browser();
    let limited = StatusCode::TOO_MANY_REQUESTS;
    assert_eq!(stranger.sign_in("alex", PASSWORD).await, limited);

    // The browser is known, also after the person signs out.
    alex.post("/api/sign-out", json!(null)).await;
    assert_eq!(alex.sign_in("alex", PASSWORD).await, StatusCode::NO_CONTENT);
    // It is known for this person only.
    for _ in 0..10 {
        site.browser().sign_in("sam", "a wrong password").await;
    }
    assert_eq!(alex.sign_in("sam", "a wrong password").await, limited);

    site.clock.advance_ms(15 * MINUTE_MS);
    assert_eq!(
        stranger.sign_in("alex", PASSWORD).await,
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn a_known_browser_is_limited_too() {
    let site = Site::new();
    let mut alex = site.with_first_person("alex").await;
    for _ in 0..10 {
        assert_eq!(
            alex.sign_in("alex", "wrong").await,
            StatusCode::UNAUTHORIZED
        );
    }
    let limited = alex.sign_in("alex", PASSWORD).await;
    assert_eq!(limited, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn whoever_runs_the_server_can_let_somebody_in_again() {
    let site = Site::new();
    let mut alex = site.with_first_person("alex").await;
    let code_of_sam = invite(&mut alex, "sam").await;
    accept(&mut site.browser(), &code_of_sam, PASSWORD).await;
    alex.post("/api/accounts/sam/role", json!("analyst")).await;
    alex.post("/api/accounts/sam/enabled", json!(false)).await;
    for name in ["sam", "new"] {
        let name = name.to_owned().try_into().unwrap();
        let editor = siem_contracts::testing::test_editor(&*site.kv, &*site.clock);
        let link = site.sign_in.rescue(&editor, &name).await.unwrap();
        let mut browser = site.browser();
        let accepted = accept(&mut browser, &code(&link), OTHER_PASSWORD).await;
        assert_eq!(accepted, StatusCode::NO_CONTENT);
        assert_eq!(browser.who().await, Some(name.to_string()));
        assert_eq!(browser.get("/api/me").await.body["role"], "admin");
    }
}

#[tokio::test]
async fn the_audit_log_says_who_came_in_and_who_did_not() {
    let site = Site::new();
    let mut alex = site.with_first_person("alex").await;
    site.clock.advance_ms(1);
    let mut stranger = site.browser();
    stranger.sign_in("alex", "a wrong password").await;
    site.clock.advance_ms(1);
    stranger.sign_in("my-secret-password", "alex").await;
    site.clock.advance_ms(1);
    alex.post("/api/sign-out", json!(null)).await;
    assert_eq!(alex.who().await, None);

    let visits = site.audit_logs().await.into_iter();
    let visits = visits.filter(|log| log["kind"] != "setting_change");
    let visits: Vec<_> = visits
        .map(|it| json!([it["kind"], it["user"], it["is_success"]]))
        .collect();
    let expected = [
        json!(["sign_in", "alex", true]),
        json!(["sign_in", "alex", false]),
        json!(["sign_in", null, false]),
        json!(["sign_out", "alex", true]),
    ];
    assert_eq!(visits, expected);
    let text = json!(site.audit_logs().await).to_string();
    assert!(!text.contains("my-secret-password") && !text.contains(PASSWORD));
}

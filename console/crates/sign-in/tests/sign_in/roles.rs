//! What admins and analysts may do, and how groups at a provider decide it.

use axum::http::StatusCode;
use serde_json::{Value, json};

use crate::fake_provider::Token;
use crate::oidc::{World, refused};
use crate::removed::{access, kim_and_alex};
use crate::site::{Browser, MINUTE_MS, PASSWORD, Site, code};

const FORBIDDEN: StatusCode = StatusCode::FORBIDDEN;
const OK: StatusCode = StatusCode::OK;

/// Whether somebody can: change something usual, change what analysts may, look at what is for admins.
async fn can(browser: &mut Browser<'_>) -> [bool; 3] {
    assert_eq!(
        browser.get("/api/thing").await.status,
        OK,
        "everybody looks"
    );
    let answers = [
        browser.post("/api/thing", json!({})).await,
        browser.post("/api/search", json!({})).await,
        browser.get("/api/secret-thing").await,
    ];
    answers.map(|answer| match answer.status {
        StatusCode::OK => true,
        status => {
            assert_eq!(status, FORBIDDEN);
            false
        }
    })
}

const ADMIN: [bool; 3] = [true; 3];
const ANALYST: [bool; 3] = [false, true, false];

#[tokio::test]
async fn an_analyst_changes_nothing_that_is_for_admins() {
    let site = Site::new();
    let mut alex = site.with_first_person("alex").await;
    assert_eq!(can(&mut alex).await, ADMIN);
    let new = json!({ "name": "sam", "role": "analyst" });
    let link = alex.post("/api/accounts", new).await;
    let mut sam = site.browser();
    let chosen = json!({ "code": code(link.body["link"].as_str().unwrap()), "password": PASSWORD });
    sam.post("/sign-in/link", chosen).await;
    assert_eq!(can(&mut sam).await, ANALYST);
    assert_eq!(sam.get("/api/me").await.body["role"], "analyst");
    let to_admin = json!("admin");
    for path in [
        "/api/accounts",
        "/api/accounts/sam/role",
        "/api/accounts/alex/password",
        "/api/accounts/alex/enabled",
        "/api/sign-in-providers/fake/access",
        "/api/sign-in-providers/fake/scim",
    ] {
        assert_eq!(sam.post(path, to_admin.clone()).await.status, FORBIDDEN);
    }
    assert_eq!(sam.get("/api/accounts").await.status, FORBIDDEN);

    // It counts at once, in both directions.
    alex.post("/api/accounts/sam/role", to_admin).await;
    assert_eq!(can(&mut sam).await, ADMIN);
    sam.post("/api/accounts/alex/role", json!("analyst")).await;
    assert_eq!(can(&mut alex).await, ANALYST);
    let own = sam.post("/api/accounts/sam/role", json!("analyst")).await;
    assert_eq!(own.status, StatusCode::BAD_REQUEST);
    let signed_out = alex.post("/api/sign-out", json!(null)).await;
    assert_eq!(signed_out.status, StatusCode::NO_CONTENT);
}

fn by_groups() -> Value {
    json!({
        "access": [
            { "to": { "group": "SIEM admins" }, "role": "admin" },
            { "to": { "group": "SIEM analysts" }, "role": "analyst" },
        ],
        "groups_claim": "https://example.com/roles",
    })
}

fn in_groups(groups: Value) -> impl Fn(&mut Token) {
    move |token| token.claims["https://example.com/roles"] = groups.clone()
}

#[tokio::test]
async fn the_groups_at_the_provider_decide() {
    let world = World::new().await;
    let (_, mut alex) = kim_and_alex(&world).await;
    let answer = alex
        .post("/api/sign-in-providers/fake/access", by_groups())
        .await;
    assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.body);
    for (groups, expected) in [
        (json!(["Everybody", "SIEM admins"]), Some(ADMIN)),
        (json!(["SIEM analysts", "SIEM admins"]), Some(ADMIN)),
        (json!("SIEM analysts"), Some(ANALYST)),
        (json!(["siem admins"]), None),
        (json!([]), None),
        (json!({ "SIEM admins": true }), None),
    ] {
        let mut kim = world.site.browser();
        let end = world.sign_in(&mut kim, in_groups(groups.clone())).await;
        match expected {
            Some(expected) => assert_eq!(can(&mut kim).await, expected, "{groups}"),
            None => assert_eq!(end, refused("not-allowed"), "{groups}"),
        }
    }
    let without = world.sign_in(&mut world.site.browser(), |_| {}).await;
    assert_eq!(without, refused("not-allowed"));
}

#[tokio::test]
async fn another_group_counts_within_an_hour() {
    let world = World::new().await;
    let (_, mut alex) = kim_and_alex(&world).await;
    alex.post("/api/sign-in-providers/fake/access", by_groups())
        .await;
    let mut kim = world.site.browser();
    world
        .sign_in(&mut kim, in_groups(json!(["SIEM admins"])))
        .await;
    for (groups, expected) in [
        (json!(["SIEM analysts"]), Some(ANALYST)),
        (json!(["SIEM admins"]), Some(ADMIN)),
        (json!([]), None),
    ] {
        world.provider.change_everybody(in_groups(groups));
        world.site.clock.advance_ms(30 * MINUTE_MS);
        assert!(kim.who().await.is_some());
        world.site.clock.advance_ms(30 * MINUTE_MS);
        match expected {
            Some(expected) => assert_eq!(can(&mut kim).await, expected),
            None => assert_eq!(kim.who().await, None),
        }
    }
}

#[tokio::test]
async fn the_role_of_somebody_from_a_provider_is_not_set_here() {
    let world = World::new().await;
    let (mut kim, mut alex) = kim_and_alex(&world).await;
    let path = "/api/accounts/kim@example.com/role";
    let answer = alex.post(path, json!("analyst")).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    let analysts = access(json!({ "domain": "example.com" }), "analyst");
    alex.post("/api/sign-in-providers/fake/access", analysts)
        .await;
    assert_eq!(can(&mut kim).await, ANALYST);
}

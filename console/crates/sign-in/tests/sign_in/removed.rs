//! People whom an organization removes at its provider, or somebody here takes off the list, while they are signed in.

use axum::http::StatusCode;
use futures::future::join_all;
use serde_json::{Value, json};
use siem_contracts::interfaces::Kv;
use sign_in::Role;

use crate::fake_provider::{Behavior, Token};
use crate::oidc::World;
use crate::site::{Browser, MINUTE_MS};

/// And browsers in which Kim and Alex are signed in, Alex with a password.
pub async fn kim_and_alex(world: &World) -> (Browser<'_>, Browser<'_>) {
    let mut kim = world.site.browser();
    assert_eq!(world.sign_in(&mut kim, |_| {}).await, "/");
    // Not the first account any more, so Alex gets a link.
    let name = "alex".to_owned().try_into().unwrap();
    let editor = siem_contracts::testing::test_editor(&*world.site.kv, &*world.site.clock);
    let link = world
        .site
        .sign_in
        .add_account(&editor, &name, Role::Admin)
        .await;
    let code = crate::site::code(&link.unwrap());
    let mut alex = world.site.browser();
    let chosen = json!({ "code": code, "password": crate::site::PASSWORD });
    let answer = alex.post("/sign-in/link", chosen).await;
    assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.body);
    (kim, alex)
}

pub fn access(to: Value, role: &str) -> Value {
    json!({ "access": [{ "to": to, "role": role }], "groups_claim": "groups" })
}

fn only_sam() -> Value {
    access(json!({ "address": "sam@example.com" }), "admin")
}

#[tokio::test]
async fn whoever_is_removed_at_the_provider_is_out_within_an_hour() {
    let world = World::new().await;
    let (mut kim, mut alex) = kim_and_alex(&world).await;
    world.provider.remove_everybody();
    world.site.clock.advance_ms(60 * MINUTE_MS - 1);
    assert!(kim.who().await.is_some() && alex.who().await.is_some());
    assert_eq!(world.provider.times_asked_again(), 0);
    world.site.clock.advance_ms(1);
    assert_eq!(kim.who().await, None);
    assert!(alex.who().await.is_some(), "a password is not from there");
    // The session is gone, so nobody asks again.
    assert_eq!(kim.who().await, None);
    assert_eq!(world.provider.times_asked_again(), 1);
}

#[tokio::test]
async fn whoever_is_still_there_stays_signed_in() {
    for behavior in [
        Behavior::Usual,
        Behavior::LikeGoogle,
        Behavior::BriefAnswers,
    ] {
        let world = World::new().await;
        world.provider.behave(behavior);
        let mut kim = world.site.browser();
        assert_eq!(world.sign_in(&mut kim, |_| {}).await, "/");
        for minutes in (5..720).step_by(5) {
            world.site.clock.advance_ms(5 * MINUTE_MS);
            assert!(kim.who().await.is_some(), "after {minutes} minutes");
        }
        assert_eq!(world.provider.times_asked_again(), 11, "every hour");
        world.site.clock.advance_ms(5 * MINUTE_MS);
        assert_eq!(kim.who().await, None, "12 hours are the limit");
    }
}

/// A page asks for many things at once, and a real provider ends everything if it sees a token twice.
#[tokio::test]
async fn many_requests_at_once_ask_the_provider_once() {
    let world = World::new().await;
    let mut kim = world.site.browser();
    world.sign_in(&mut kim, |_| {}).await;
    for round in 1..=3 {
        // Twice in the last moment in which the session still counts as used.
        world.site.clock.advance_ms(59 * MINUTE_MS);
        assert!(kim.who().await.is_some());
        world.site.clock.advance_ms(59 * MINUTE_MS);
        let requests = (0..10).map(|_| {
            let mut kim = kim.clone();
            async move { kim.who().await }
        });
        assert!(join_all(requests).await.iter().all(Option::is_some));
        assert_eq!(world.provider.times_asked_again(), round);
    }
}

#[tokio::test]
async fn a_provider_that_does_not_answer_keeps_nobody_in_for_long() {
    for behavior in [Behavior::Broken, Behavior::NoRefreshTokens] {
        let world = World::new().await;
        world.provider.behave(behavior);
        let mut kim = world.site.browser();
        world.sign_in(&mut kim, |_| {}).await;
        for _ in 0..129 {
            world.site.clock.advance_ms(MINUTE_MS);
            assert!(kim.who().await.is_some());
        }
        world.site.clock.advance_ms(MINUTE_MS);
        assert_eq!(kim.who().await, None);
    }
}

#[tokio::test]
async fn a_provider_that_answers_again_is_believed_again() {
    let world = World::new().await;
    let mut kim = world.site.browser();
    world.sign_in(&mut kim, |_| {}).await;
    world.provider.behave(Behavior::Broken);
    world.site.clock.advance_ms(59 * MINUTE_MS);
    assert!(kim.who().await.is_some());
    world.site.clock.advance_ms(MINUTE_MS);
    for _ in 0..3 {
        assert!(kim.who().await.is_some());
    }
    assert_eq!(world.provider.times_asked_again(), 1, "not all the time");
    world.provider.behave(Behavior::Usual);
    world.site.clock.advance_ms(MINUTE_MS);
    assert!(kim.who().await.is_some());
    for minutes in [29, 30] {
        world.site.clock.advance_ms(minutes * MINUTE_MS);
        assert!(kim.who().await.is_some());
    }
    assert_eq!(world.provider.times_asked_again(), 2);
}

#[tokio::test]
async fn the_provider_can_say_something_else_later() {
    type Change = fn(&mut Token);
    let changes: [(&str, Change, bool); 4] = [
        (
            "another address that is allowed",
            |token| token.claims["email"] = json!("new@example.com"),
            true,
        ),
        (
            "an address that is not allowed",
            |token| token.claims["email"] = json!("kim@elsewhere.example"),
            false,
        ),
        (
            "another person",
            |token| token.claims["sub"] = json!("person-2"),
            false,
        ),
        // It says nothing about the person, so the session can go on for a while.
        (
            "signed by somebody else",
            |token| token.is_signed_by_somebody_else = true,
            true,
        ),
    ];
    for (what, change, stays) in changes {
        let world = World::new().await;
        let mut kim = world.site.browser();
        world.sign_in(&mut kim, |_| {}).await;
        world.provider.change_everybody(change);
        world.site.clock.advance_ms(59 * MINUTE_MS);
        assert!(kim.who().await.is_some());
        world.site.clock.advance_ms(MINUTE_MS);
        assert_eq!(kim.who().await.is_some(), stays, "{what}");
    }
}

#[tokio::test]
async fn whoever_is_taken_off_the_list_is_out_at_once() {
    let world = World::new().await;
    let (mut kim, mut alex) = kim_and_alex(&world).await;
    const ALLOWED: &str = "/api/sign-in-providers/fake/access";
    let answer = alex.post(ALLOWED, only_sam()).await;
    assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.body);
    assert_eq!(kim.who().await, None);
    let end = world.sign_in(&mut kim, |_| {}).await;
    assert_eq!(end, "/sign-in#refused=not-allowed");
    assert_eq!(world.provider.times_asked_again(), 0);

    let unreadable = alex
        .post(ALLOWED, access(json!({ "domain": "a b" }), "admin"))
        .await;
    assert_eq!(unreadable.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_disabled_provider_lets_nobody_in_or_stay() {
    let world = World::new().await;
    let (mut kim, mut alex) = kim_and_alex(&world).await;
    alex.post("/api/sign-in-providers/fake/enabled", json!(false))
        .await;
    assert_eq!(kim.who().await, None);
    let start = kim.post("/sign-in/fake/start", json!(null)).await;
    assert_eq!(start.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn nobody_shuts_themselves_out() {
    let world = World::new().await;
    let mut kim = world.site.browser();
    world.sign_in(&mut kim, |_| {}).await;
    let changes = [
        ("access", only_sam()),
        (
            "access",
            access(json!({ "domain": "example.com" }), "analyst"),
        ),
        ("access", json!({ "access": [] })),
        ("enabled", json!(false)),
    ];
    for (what, change) in changes {
        let path = format!("/api/sign-in-providers/fake/{what}");
        let answer = kim.post(&path, change).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    }
    assert!(kim.who().await.is_some());
}

#[tokio::test]
async fn whoever_reads_the_database_cannot_ask_the_provider() {
    let world = World::new().await;
    let mut kim = world.site.browser();
    world.sign_in(&mut kim, |_| {}).await;
    let tokens = world.provider.refresh_tokens();
    assert_eq!(tokens.len(), 1);
    let sessions = world.site.kv.query("session", "", None, 10).await.unwrap();
    assert!(!sessions.records[0].value.contains(&tokens[0]));
}

//! What a provider tells us over SCIM. The messages look like those of Okta and Microsoft.

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use futures::future::join_all;
use serde_json::{Value, json};
use siem_contracts::interfaces::Kv;
use tower::ServiceExt;

use crate::crashes::StopsAfter;
use crate::oidc::{World, refused};
use crate::removed::kim_and_alex;
use crate::site::{Browser, MINUTE_MS};

const PATCH: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const SETTING: &str = "/api/sign-in-providers/fake/scim";

/// The part of a provider that sends its people.
struct Sender {
    router: Router,
    token: String,
}

impl Sender {
    async fn start(world: &World, admin: &mut Browser<'_>) -> Self {
        let answer = admin.post(SETTING, json!(null)).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        let address = answer.body["scim_address"].as_str().unwrap();
        assert!(address.ends_with("/scim/fake/v2"), "{address}");
        let token = answer.body["token"].as_str().unwrap().to_owned();
        Self {
            router: world.site.router.clone(),
            token,
        }
    }

    async fn send(&self, method: &str, path: &str, body: Value) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(format!("/scim/fake/v2/{path}"))
            .header(header::AUTHORIZATION, format!("Bearer {}", self.token))
            .header(header::CONTENT_TYPE, "application/scim+json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let answer = self.router.clone().oneshot(request).await;
        let (head, body) = answer.unwrap().into_parts();
        let body = to_bytes(body, usize::MAX).await.unwrap();
        (
            head.status,
            serde_json::from_slice(&body).unwrap_or_default(),
        )
    }

    async fn status_of_users(&self) -> StatusCode {
        self.send("GET", "Users", json!(null)).await.0
    }

    async fn get(&self, path: &str) -> Value {
        let (status, body) = self.send("GET", path, json!(null)).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        body
    }

    /// Returns the ID.
    async fn add(&self, path: &str, body: Value) -> String {
        let (status, body) = self.send("POST", path, body).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let id = body["id"].as_str().unwrap().to_owned();
        assert!(body["meta"]["location"].as_str().unwrap().ends_with(&id));
        id
    }

    async fn add_kim(&self) -> String {
        let kim = json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "userName": "Kim@example.com",
            "name": { "givenName": "Kim", "familyName": "Example" },
            "emails": [{ "primary": true, "value": "kim@example.com", "type": "work" }],
            "displayName": "Kim Example", "externalId": "00u1", "active": true,
        });
        self.add("Users", kim).await
    }

    async fn patch(&self, path: &str, operations: Value) {
        let body = json!({ "schemas": [PATCH], "Operations": operations });
        let (status, body) = self.send("PATCH", path, body).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}

#[tokio::test]
async fn whoever_is_deactivated_is_out_at_once() {
    // As Okta writes it, and as Microsoft does.
    for operation in [
        json!({ "op": "replace", "value": { "active": false } }),
        json!({ "op": "Replace", "path": "active", "value": "False" }),
        json!({ "op": "replace", "path": "urn:ietf:params:scim:schemas:core:2.0:User:active", "value": false }),
    ] {
        let world = World::new().await;
        let (_, mut alex) = kim_and_alex(&world).await;
        let sender = Sender::start(&world, &mut alex).await;
        let id = sender.add_kim().await;
        let mut kim = world.site.browser();
        assert_eq!(world.sign_in(&mut kim, |_| {}).await, "/");
        let path = format!("Users/{id}");
        sender.patch(&path, json!([operation])).await;
        assert_eq!(kim.who().await, None, "{operation}");
        assert_eq!(sender.get(&path).await["active"], false);
        // Also if the sign-in at the provider still works.
        assert_eq!(
            world.sign_in(&mut kim, |_| {}).await,
            refused("not-allowed")
        );
        sender
            .patch(
                &path,
                json!([{ "op": "replace", "path": "active", "value": true }]),
            )
            .await;
        assert_eq!(world.sign_in(&mut kim, |_| {}).await, "/");
    }
}

#[tokio::test]
async fn whoever_is_deleted_is_out_until_they_are_added_again() {
    let world = World::new().await;
    let (_, mut alex) = kim_and_alex(&world).await;
    let sender = Sender::start(&world, &mut alex).await;
    let path = format!("Users/{}", sender.add_kim().await);
    let mut kim = world.site.browser();
    world.sign_in(&mut kim, |_| {}).await;
    let (status, _) = sender.send("DELETE", &path, json!(null)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(kim.who().await, None);
    assert_eq!(
        world.sign_in(&mut kim, |_| {}).await,
        refused("not-allowed")
    );
    for method in ["GET", "DELETE", "PATCH"] {
        let body = json!({ "Operations": [] });
        let (status, _) = sender.send(method, &path, body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method}");
    }
    assert_eq!(sender.get("Users").await["totalResults"], 0);
    sender.add_kim().await;
    assert_eq!(world.sign_in(&mut kim, |_| {}).await, "/");
}

#[tokio::test]
async fn whoever_was_signed_in_before_is_known_within_an_hour() {
    let world = World::new().await;
    let (mut kim, mut alex) = kim_and_alex(&world).await;
    let sender = Sender::start(&world, &mut alex).await;
    let path = format!("Users/{}", sender.add_kim().await);
    assert!(kim.who().await.is_some());
    sender
        .patch(
            &path,
            json!([{ "op": "replace", "path": "active", "value": false }]),
        )
        .await;
    world.site.clock.advance_ms(59 * MINUTE_MS);
    assert!(kim.who().await.is_some());
    world.site.clock.advance_ms(MINUTE_MS);
    assert_eq!(kim.who().await, None);
}

#[tokio::test]
async fn groups_give_roles_at_once() {
    let world = World::new().await;
    let (_, mut alex) = kim_and_alex(&world).await;
    let sender = Sender::start(&world, &mut alex).await;
    let kim_id = sender.add_kim().await;
    let access = json!({ "access": [
        { "to": { "group": "SIEM admins" }, "role": "admin" },
        { "to": { "group": "analysts-in-microsoft" }, "role": "analyst" },
    ] });
    let answer = alex
        .post("/api/sign-in-providers/fake/access", access)
        .await;
    assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.body);
    let mut kim = world.site.browser();
    assert_eq!(
        world.sign_in(&mut kim, |_| {}).await,
        refused("not-allowed")
    );
    let analysts = json!({ "displayName": "Analysts", "externalId": "analysts-in-microsoft", "members": [{ "value": kim_id }] });
    let analysts = format!("Groups/{}", sender.add("Groups", analysts).await);
    let admins = json!({ "displayName": "SIEM admins", "members": [] });
    let admins = format!("Groups/{}", sender.add("Groups", admins).await);
    assert_eq!(world.sign_in(&mut kim, |_| {}).await, "/");
    let one = json!([{ "value": kim_id }]);
    // Each change, and whether Kim is an admin after it. None if Kim is out.
    let changes = [
        (
            &admins,
            json!({ "op": "add", "path": "members", "value": one }),
            Some("admin"),
        ),
        (
            &admins,
            json!({ "op": "remove", "path": format!("members[value eq \"{kim_id}\"]") }),
            Some("analyst"),
        ),
        (
            &admins,
            json!({ "op": "replace", "value": { "displayName": "SIEM admins", "members": one } }),
            Some("admin"),
        ),
        (
            &admins,
            json!({ "op": "Remove", "path": "members", "value": one }),
            Some("analyst"),
        ),
        (
            &admins,
            json!({ "op": "Add", "path": "members", "value": [{ "value": "somebody" }] }),
            Some("analyst"),
        ),
        (
            &analysts,
            json!({ "op": "replace", "path": "members", "value": [] }),
            None,
        ),
    ];
    for (group, change, role) in changes {
        sender.patch(group, json!([change])).await;
        let now = kim.get("/api/me").await;
        assert_eq!(now.body["role"].as_str(), role, "{change}");
    }
    let members = &sender.get(&admins).await["members"];
    assert_eq!(*members, json!([{ "value": "somebody" }]));
    let (status, _) = sender.send("DELETE", &admins, json!(null)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn only_the_token_of_the_provider_opens_it() {
    let world = World::new().await;
    let (mut kim, mut alex) = kim_and_alex(&world).await;
    let nobody = Sender {
        router: world.site.router.clone(),
        token: String::new(),
    };
    assert_eq!(
        nobody.status_of_users().await,
        StatusCode::UNAUTHORIZED,
        "it is off"
    );
    let first = Sender::start(&world, &mut alex).await;
    first.add_kim().await;
    assert_eq!(nobody.status_of_users().await, StatusCode::UNAUTHORIZED);
    assert_eq!(first.status_of_users().await, StatusCode::OK);
    // A session of a person is no token, and a token is no session.
    assert_eq!(
        kim.get("/scim/fake/v2/Users").await.status,
        StatusCode::UNAUTHORIZED
    );
    kim.cookies
        .insert("session".to_owned(), first.token.clone());
    assert_eq!(kim.who().await, None);

    // A new token ends the old one, and nothing is forgotten.
    let second = Sender::start(&world, &mut alex).await;
    assert_eq!(first.status_of_users().await, StatusCode::UNAUTHORIZED);
    assert_eq!(second.get("Users").await["totalResults"], 1);

    let settings = world.site.kv.query("sign_in_provider", "", None, 10).await;
    let settings = settings.unwrap();
    assert!(!settings.records[0].value.contains(&second.token));
    let shown = alex.get("/api/sign-in-providers").await.body.to_string();
    assert!(!shown.contains("hash") && !shown.contains(&second.token));
}

#[tokio::test]
async fn after_it_was_off_nothing_old_counts() {
    let world = World::new().await;
    let (_, mut alex) = kim_and_alex(&world).await;
    let sender = Sender::start(&world, &mut alex).await;
    sender.add_kim().await;
    let off = alex.delete(SETTING).await;
    assert_eq!(off.status, StatusCode::NO_CONTENT);
    let (status, _) = sender.send("GET", "Users", json!(null)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let again = Sender::start(&world, &mut alex).await;
    assert_eq!(again.get("Users").await["totalResults"], 0);
}

#[tokio::test]
async fn a_provider_finds_what_it_sent() {
    let world = World::new().await;
    let (_, mut alex) = kim_and_alex(&world).await;
    let sender = Sender::start(&world, &mut alex).await;
    let kim = sender.add_kim().await;
    for number in 0..5 {
        let user = json!({ "userName": format!("person-{number}@example.com") });
        sender.add("Users", user).await;
    }
    let found = |filter: &str| {
        let filter: String = url::form_urlencoded::byte_serialize(filter.as_bytes()).collect();
        format!("Users?filter={filter}")
    };
    for (filter, total) in [
        ("userName eq \"kim@EXAMPLE.com\"", 1),
        ("externalId eq \"00u1\"", 1),
        ("userName eq \"nobody\"", 0),
        ("userName eq \"a \\\"quoted\\\" name\"", 0),
    ] {
        let answer = sender.get(&found(filter)).await;
        assert_eq!(answer["totalResults"], total, "{filter}");
        if total == 1 {
            assert_eq!(answer["Resources"][0]["id"], json!(kim));
        }
    }
    for filter in ["userName co \"kim\"", "shoeSize eq \"7\"", "nonsense"] {
        let (status, body) = sender.send("GET", &found(filter), json!(null)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["scimType"], "invalidFilter");
    }
    let page = sender.get("Users?startIndex=5&count=10").await;
    assert_eq!(
        (&page["totalResults"], &page["itemsPerPage"]),
        (&json!(6), &json!(2))
    );
    assert_eq!(sender.get("Users?count=0").await["itemsPerPage"], 0);

    let group = json!({ "displayName": "G", "members": [{ "value": kim }] });
    let group = sender.add("Groups", group).await;
    let brief = sender
        .get(&format!("Groups/{group}?excludedAttributes=members"))
        .await;
    assert_eq!(
        (&brief["displayName"], &brief["members"]),
        (&json!("G"), &json!(null))
    );
    assert_eq!(
        sender.get("ServiceProviderConfig").await["patch"]["supported"],
        true
    );
    assert_eq!(sender.get("ResourceTypes").await["totalResults"], 2);
}

#[tokio::test]
async fn what_makes_no_sense_is_refused_and_changes_nothing() {
    let world = World::new().await;
    let (_, mut alex) = kim_and_alex(&world).await;
    let sender = Sender::start(&world, &mut alex).await;
    let path = format!("Users/{}", sender.add_kim().await);
    let before = sender.get(&path).await;
    let patch = |operation: Value| json!({ "Operations": [{ "op": "replace", "path": "active", "value": false }, operation] });
    let bad = [
        (
            "POST",
            "Users",
            json!({ "userName": "KIM@example.com" }),
            StatusCode::CONFLICT,
        ),
        (
            "POST",
            "Users",
            json!({ "active": true }),
            StatusCode::BAD_REQUEST,
        ),
        (
            "POST",
            "Users",
            json!({ "userName": 7 }),
            StatusCode::BAD_REQUEST,
        ),
        (
            "POST",
            "Users",
            json!({ "userName": "x".repeat(2_000) }),
            StatusCode::BAD_REQUEST,
        ),
        (
            "POST",
            "Groups",
            json!({ "members": [] }),
            StatusCode::BAD_REQUEST,
        ),
        (
            "PUT",
            &path,
            json!({ "active": true }),
            StatusCode::BAD_REQUEST,
        ),
        (
            "PATCH",
            &path,
            patch(json!({ "op": "invent" })),
            StatusCode::BAD_REQUEST,
        ),
        (
            "PATCH",
            &path,
            patch(json!({ "op": "replace", "path": "active", "value": "perhaps" })),
            StatusCode::BAD_REQUEST,
        ),
        (
            "PATCH",
            &path,
            patch(json!({ "op": "remove", "path": "userName" })),
            StatusCode::BAD_REQUEST,
        ),
        (
            "PATCH",
            &path,
            patch(json!({ "op": "add", "path": "emails[type", "value": "x" })),
            StatusCode::BAD_REQUEST,
        ),
        (
            "PATCH",
            &path,
            patch(json!({ "op": "add", "value": "x" })),
            StatusCode::BAD_REQUEST,
        ),
    ];
    for (method, path, body, expected) in bad {
        let (status, answer) = sender.send(method, path, body.clone()).await;
        assert_eq!(status, expected, "{method} {body}");
        assert_eq!(answer["status"], json!(expected.as_u16().to_string()));
    }
    let many: Vec<_> = (0..5_001)
        .map(|it| json!({ "value": it.to_string() }))
        .collect();
    let large = json!({ "displayName": "Everybody", "members": many });
    let (status, _) = sender.send("POST", "Groups", large).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(sender.get(&path).await, before);
}

#[tokio::test]
async fn a_whole_new_version_replaces_everything() {
    let world = World::new().await;
    let (_, mut alex) = kim_and_alex(&world).await;
    let sender = Sender::start(&world, &mut alex).await;
    let path = format!("Users/{}", sender.add_kim().await);
    let mut kim = world.site.browser();
    world.sign_in(&mut kim, |_| {}).await;
    let new = json!({ "id": "ignored", "userName": "kim@example.com", "active": true, "emails": [{ "value": "k@example.com" }] });
    let (status, body) = sender.send("PUT", &path, new).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["externalId"], json!(null));
    assert_eq!(
        body["emails"],
        json!([{ "value": "k@example.com", "primary": true }])
    );
    assert!(path.ends_with(body["id"].as_str().unwrap()));
    assert!(kim.who().await.is_some());
    let gone = json!({ "userName": "kim@example.com", "active": false });
    sender.send("PUT", &path, gone).await;
    assert_eq!(kim.who().await, None);
}

#[tokio::test]
async fn changes_at_the_same_moment_all_count() {
    let world = World::new().await;
    let (_, mut alex) = kim_and_alex(&world).await;
    let mut sender = Sender::start(&world, &mut alex).await;
    let overlapping = StopsAfter {
        kv: world.site.kv.clone(),
        writes_left: i64::MAX.into(),
    };
    let site = world.site.in_another_process(Arc::new(overlapping));
    sender.router = site.router;
    let group = sender.add("Groups", json!({ "displayName": "G" })).await;
    let path = format!("Groups/{group}");
    let changes = (0..20).map(|number| {
        let add = json!([{ "op": "add", "path": "members", "value": [{ "value": format!("m{number}") }] }]);
        sender.patch(&path, add)
    });
    join_all(changes).await;
    let members = sender.get(&path).await["members"].clone();
    assert_eq!(members.as_array().unwrap().len(), 20);
}

#[tokio::test]
async fn the_audit_log_says_what_the_provider_changed() {
    let world = World::new().await;
    let (_, mut alex) = kim_and_alex(&world).await;
    let sender = Sender::start(&world, &mut alex).await;
    let kim = sender.add_kim().await;
    world.site.clock.advance_ms(1);
    let group = json!({ "displayName": "Admins", "members": [{ "value": kim }] });
    let group = sender.add("Groups", group).await;
    world.site.clock.advance_ms(1);
    let out = json!([{ "op": "replace", "value": { "active": false } }]);
    sender.patch(&format!("Users/{kim}"), out.clone()).await;
    sender.patch(&format!("Users/{kim}"), out).await;
    world.site.clock.advance_ms(1);
    let nobody = json!([{ "op": "remove", "path": "members" }]);
    sender.patch(&format!("Groups/{group}"), nobody).await;

    let mut logs = world.site.audit_logs().await;
    logs.retain(|log| log["kind"] == "directory_change");
    let told: Vec<_> = logs
        .iter()
        .map(|it| json!([it["user"], it["action"], it["what"]]))
        .collect();
    let expected = [
        json!(["fake", "create", "directory_member"]),
        json!(["fake", "create", "directory_group"]),
        json!(["fake", "update", "directory_member"]),
        json!(["fake", "update", "directory_group"]),
    ];
    assert_eq!(told, expected, "what changes nothing is not told");
    assert_eq!(logs[1]["new_value"]["members_added"], json!([kim]));
    assert_eq!(logs[2]["new_value"]["is_active"], false);
    assert_eq!(logs[3]["new_value"]["members_removed"], json!([kim]));
}

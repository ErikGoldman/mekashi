//! People who sign in at a provider, and everything that can be wrong with that.

use axum::http::StatusCode;
use futures::future::join_all;
use serde_json::json;
use siem_contracts::testing::test_editor;
use sign_in::{Grant, OidcSetting, Role, Whom, save_sign_in_provider};

use crate::fake_provider::{CLIENT_ID, CLIENT_SECRET, FakeProvider, Token};
use crate::site::{Browser, MINUTE_MS, Site};

type Falsify = fn(&mut Token);
/// And what it is.
type Mistake = (&'static str, Falsify);

const WAY: &str = "/sign-in/fake";

pub struct World {
    pub site: Site,
    pub provider: FakeProvider,
}

impl World {
    pub async fn new() -> Self {
        Self::allowing(&["example.com"], false).await
    }

    async fn allowing(allowed: &[&str], vouches_for_addresses: bool) -> Self {
        let world = Self {
            site: Site::new(),
            provider: FakeProvider::start().await,
        };
        world.site.secrets.insert("the secret", CLIENT_SECRET);
        world.add("fake", allowed, vouches_for_addresses).await;
        world
    }

    async fn add(&self, provider_id: &str, allowed: &[&str], vouches_for_addresses: bool) {
        let setting = OidcSetting {
            provider_id: provider_id.parse().unwrap(),
            name: "Fake".parse().unwrap(),
            issuer: self.provider.issuer().parse().unwrap(),
            client_id: CLIENT_ID.parse().unwrap(),
            client_secret_ref: "the secret".parse().unwrap(),
            access: allowed.iter().map(|it| admin(it)).collect(),
            groups_claim: Some("groups".parse().unwrap()),
            scim: None,
            vouches_for_addresses,
            is_enabled: true,
        };
        let editor = test_editor(&*self.site.kv, &*self.site.clock);
        save_sign_in_provider(&editor, &setting).await.unwrap();
    }

    /// Goes to the provider, agrees there and comes back. Returns where the browser ends up.
    pub async fn sign_in(
        &self,
        browser: &mut Browser<'_>,
        change: impl FnOnce(&mut Token),
    ) -> String {
        let back = self.approved(browser, change).await;
        come_back(browser, &back).await
    }

    async fn approved(&self, browser: &mut Browser<'_>, change: impl FnOnce(&mut Token)) -> String {
        let answer = browser.post(&format!("{WAY}/start"), json!(null)).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        self.provider
            .approve(answer.body["go_to"].as_str().unwrap(), change)
    }

    async fn names(&self) -> Vec<String> {
        let accounts = self.site.sign_in.accounts().await.unwrap();
        accounts
            .iter()
            .map(|account| account.name.to_string())
            .collect()
    }
}

async fn come_back(browser: &mut Browser<'_>, back: &str) -> String {
    let answer = browser.get(back).await;
    assert_eq!(answer.status, StatusCode::SEE_OTHER, "{}", answer.body);
    answer.location().to_owned()
}

/// Lets an address, or everybody of a domain, in.
fn admin(who: &str) -> Grant {
    let text = who.parse().unwrap();
    Grant {
        to: match who.contains('@') {
            true => Whom::Address(text),
            false => Whom::Domain(text),
        },
        role: Role::Admin,
    }
}

pub fn refused(why: &str) -> String {
    format!("/sign-in#refused={why}")
}

#[tokio::test]
async fn somebody_who_is_allowed_gets_an_account_and_keeps_it() {
    let world = World::new().await;
    let mut kim = world.site.browser();
    assert_eq!(world.sign_in(&mut kim, |_| {}).await, "/");
    assert_eq!(kim.who().await.as_deref(), Some("kim@example.com"));
    // The address changed, but it is the same person.
    let mut elsewhere = world.site.browser();
    let other_address = |token: &mut Token| token.claims["email"] = json!("new@example.com");
    assert_eq!(world.sign_in(&mut elsewhere, other_address).await, "/");
    assert_eq!(elsewhere.who().await.as_deref(), Some("kim@example.com"));
    assert_eq!(world.names().await, ["kim@example.com"]);
    let moved_away = |token: &mut Token| token.claims["email"] = json!("kim@elsewhere.example");
    let end = world.sign_in(&mut elsewhere, moved_away).await;
    assert_eq!(end, refused("not-allowed"));
}

#[tokio::test]
async fn a_bad_token_lets_nobody_in() {
    let falsify: [Mistake; 13] = [
        ("issuer", |token| {
            token.claims["iss"] = json!("https://evil.example")
        }),
        ("audience", |token| {
            token.claims["aud"] = json!("another-client")
        }),
        ("more audiences", |token| {
            token.claims["aud"] = json!([CLIENT_ID, "another"])
        }),
        ("nonce", |token| token.claims["nonce"] = json!("another")),
        ("no nonce", |token| {
            token.claims.as_object_mut().unwrap().remove("nonce");
        }),
        ("expired", |token| {
            let issued = token.claims["iat"].as_u64().unwrap();
            token.claims["exp"] = json!(issued - 1);
        }),
        ("no end", |token| {
            token.claims.as_object_mut().unwrap().remove("exp");
        }),
        ("signature", |token| token.is_signed_by_somebody_else = true),
        ("not signed", |token| token.header["alg"] = json!("none")),
        ("signed with a secret", |token| {
            token.header["alg"] = json!("HS256")
        }),
        ("access token", |token| {
            token.claims["at_hash"] = json!("bm90LWl0")
        }),
        ("unknown key", |token| token.header["kid"] = json!("k2")),
        ("no subject", |token| {
            token.claims.as_object_mut().unwrap().remove("sub");
        }),
    ];
    let world = World::new().await;
    for (what, change) in falsify {
        let mut browser = world.site.browser();
        let end = world.sign_in(&mut browser, change).await;
        assert_eq!(end, refused("not-confirmed"), "{what}");
        assert_eq!(browser.who().await, None, "{what}");
    }
    assert!(world.names().await.is_empty());
}

#[tokio::test]
async fn somebody_who_is_not_allowed_gets_no_account() {
    let world = World::allowing(&["example.com", "guest@elsewhere.example"], false).await;
    let refuse: [Falsify; 6] = [
        |token| token.claims["email"] = json!("kim@evil.example"),
        |token| token.claims["email"] = json!("kim@sub.example.com"),
        |token| token.claims["email"] = json!("kim@example.com@evil.example"),
        |token| token.claims["email_verified"] = json!(false),
        |token| {
            token
                .claims
                .as_object_mut()
                .unwrap()
                .remove("email_verified");
        },
        |token| {
            token.claims.as_object_mut().unwrap().remove("email");
        },
    ];
    for change in refuse {
        let mut browser = world.site.browser();
        assert_eq!(
            world.sign_in(&mut browser, change).await,
            refused("not-allowed")
        );
        assert_eq!(browser.who().await, None);
    }
    assert!(world.names().await.is_empty());
    let guest = |token: &mut Token| token.claims["email"] = json!("guest@elsewhere.example");
    assert_eq!(world.sign_in(&mut world.site.browser(), guest).await, "/");
}

#[tokio::test]
async fn an_organization_can_vouch_for_its_addresses() {
    let world = World::allowing(&["example.com"], true).await;
    let not_said = |token: &mut Token| {
        token
            .claims
            .as_object_mut()
            .unwrap()
            .remove("email_verified");
    };
    assert_eq!(
        world.sign_in(&mut world.site.browser(), not_said).await,
        "/"
    );
}

#[tokio::test]
async fn the_same_address_does_not_open_the_account_of_somebody_else() {
    let world = World::new().await;
    world.site.with_first_person("kim@example.com").await;
    let mut browser = world.site.browser();
    assert_eq!(
        world.sign_in(&mut browser, |_| {}).await,
        refused("name-taken")
    );
    assert_eq!(
        world.sign_in(&mut browser, |_| {}).await,
        refused("name-taken")
    );
    assert_eq!(browser.who().await, None);

    let world = World::new().await;
    world.sign_in(&mut world.site.browser(), |_| {}).await;
    let other_person = |token: &mut Token| token.claims["sub"] = json!("person-2");
    let end = world.sign_in(&mut world.site.browser(), other_person).await;
    assert_eq!(end, refused("name-taken"));
}

#[tokio::test]
async fn the_way_back_works_once() {
    let world = World::new().await;
    let mut kim = world.site.browser();
    let back = world.approved(&mut kim, |_| {}).await;
    // At the same moment, as if somebody clicked twice.
    let tries = (0..5).map(|_| {
        let (mut browser, back) = (kim.clone(), back.clone());
        async move { come_back(&mut browser, &back).await }
    });
    let mut ends = join_all(tries).await;
    ends.sort();
    let again = refused("not-started-here");
    assert_eq!(ends[0], "/");
    assert_eq!(ends[1..], vec![again.clone(); 4]);
    assert_eq!(come_back(&mut kim, &back).await, again);
}

#[tokio::test]
async fn the_way_back_works_only_where_and_when_it_was_started() {
    let world = World::new().await;
    let not_here = refused("not-started-here");
    let mut mallory = world.site.browser();
    let back = world.approved(&mut mallory, |_| {}).await;
    // Mallory wants the victim to use the account of Mallory.
    let mut victim = world.site.browser();
    assert_eq!(come_back(&mut victim, &back).await, not_here);
    world.approved(&mut victim, |_| {}).await;
    assert_eq!(come_back(&mut victim, &back).await, not_here);

    let mut kim = world.site.browser();
    let back = world.approved(&mut kim, |_| {}).await;
    world.site.clock.advance_ms(10 * MINUTE_MS);
    assert_eq!(come_back(&mut kim, &back).await, not_here);
    for back in ["/back", "/back?state=made-up&code=1"] {
        assert_eq!(come_back(&mut kim, &format!("{WAY}{back}")).await, not_here);
    }
}

#[tokio::test]
async fn the_answer_of_another_provider_is_refused() {
    let world = World::new().await;
    world.add("other", &["example.com"], false).await;
    let mut kim = world.site.browser();
    let back = world.approved(&mut kim, |_| {}).await;
    let to_other = back.replace(WAY, "/sign-in/other");
    assert_eq!(
        come_back(&mut kim, &to_other).await,
        refused("not-started-here")
    );
    let (path, _) = back.split_once("&iss=").unwrap();
    let mixed_up = format!("{path}&iss=https%3A%2F%2Fevil.example");
    assert_eq!(
        come_back(&mut kim, &mixed_up).await,
        refused("not-confirmed")
    );
}

#[tokio::test]
async fn somebody_who_says_no_at_the_provider_is_not_signed_in() {
    let world = World::new().await;
    let mut kim = world.site.browser();
    let back = world.approved(&mut kim, |_| {}).await;
    let state = back.split_once("state=").unwrap().1;
    let no = format!("{WAY}/back?error=access_denied&state={state}");
    assert_eq!(come_back(&mut kim, &no).await, refused("not-confirmed"));
    assert_eq!(kim.who().await, None);
}

#[tokio::test]
async fn a_disabled_person_is_out() {
    let world = World::new().await;
    let mut kim = world.site.browser();
    world.sign_in(&mut kim, |_| {}).await;
    let mut admin = world.site.browser();
    let sam = |token: &mut Token| {
        token.claims["sub"] = json!("person-2");
        token.claims["email"] = json!("sam@example.com");
    };
    world.sign_in(&mut admin, sam).await;
    let link = admin
        .post("/api/accounts/kim@example.com/password", json!(null))
        .await;
    assert_eq!(
        link.status,
        StatusCode::BAD_REQUEST,
        "a password would outlive the provider"
    );
    admin
        .post("/api/accounts/kim@example.com/enabled", json!(false))
        .await;
    assert_eq!(kim.who().await, None);
    assert_eq!(world.sign_in(&mut kim, |_| {}).await, refused("disabled"));
}

#[tokio::test]
async fn a_first_sign_in_that_was_cut_off_or_done_twice_still_works() {
    let world = World::new().await;
    let tries = (0..4).map(|_| {
        let world = &world;
        async move { world.sign_in(&mut world.site.browser(), |_| {}).await }
    });
    assert_eq!(join_all(tries).await, vec!["/"; 4]);
    assert_eq!(world.names().await, ["kim@example.com"]);

    // As if the program had stopped after it made the account.
    use siem_contracts::interfaces::Kv;
    let kv = &*world.site.kv;
    let identities = kv.query("identity", "", None, 10).await.unwrap().records;
    let now = siem_contracts::interfaces::Clock::now(&*world.site.clock);
    siem_contracts::settings::expire_record(kv, &identities[0], &now)
        .await
        .unwrap();
    assert_eq!(world.sign_in(&mut world.site.browser(), |_| {}).await, "/");
}

#[tokio::test]
async fn a_provider_without_encryption_is_refused() {
    let site = Site::new();
    let mut setting = OidcSetting {
        provider_id: "p".parse().unwrap(),
        name: "P".parse().unwrap(),
        issuer: "http://accounts.example".parse().unwrap(),
        client_id: "c".parse().unwrap(),
        client_secret_ref: "s".parse().unwrap(),
        access: vec![],
        groups_claim: None,
        scim: None,
        vouches_for_addresses: false,
        is_enabled: true,
    };
    let editor = test_editor(&*site.kv, &*site.clock);
    assert!(save_sign_in_provider(&editor, &setting).await.is_err());
    setting.issuer = "https://accounts.example".parse().unwrap();
    save_sign_in_provider(&editor, &setting).await.unwrap();
}

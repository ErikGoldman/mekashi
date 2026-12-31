//! How a parser goes live, with the proved programs `parser_promotion` and `parse_worker`.

use std::num::NonZeroU64;
use std::sync::Arc;

use decision_programs::{ProgramClient, built_programs};
use parsers::{Candidate, ParserPromoter, PromotionError, PromotionReport, parser_tests, versions};
use siem_contracts::interfaces::{Clock, Kv};
use siem_contracts::raw_object::RawRecord;
use siem_contracts::testing::ManualClock;
use siem_contracts::{
    ActiveParser, ErrorKind, NonEmptyText, ParserTest, RawObjectRef, SourceId, Timestamp, kv_keys,
};

use crate::sandbox::sandbox;
use crate::stores::{Output, Stores, TIME_LIMIT, record};

const SOURCE: &str = "app";

/// Reads "<user> <text>", and gives as many events for it as `copies` says.
fn program(user_field: &str, copies: usize) -> String {
    let event = format!(
        r#"{{
            "event_time": parse_timestamp!("2026-01-15T10:00:00Z", "%+"),
            "ocsf": {{
                "category_uid": 0, "class_uid": 0, "activity_id": 0, "type_uid": 0, "severity_id": 1,
                "metadata": {{"version": "1.3.0", "product": {{"name": "p", "vendor_name": "v"}}}},
                "message": found.text, {user_field}
            }},
            "unmapped": {{}},
        }}"#
    );
    let events = vec![event; copies].join(",");
    format!("found = parse_regex!(.body, r'^(?P<user>\\w+) (?P<text>\\w+)$')\n[{events}]")
}

const USER: &str = r#""user": {"name": found.user}"#;

/// Whoever changes parsers in these tests.
pub fn person() -> NonEmptyText {
    "alex".parse().unwrap()
}

fn source() -> SourceId {
    SourceId::try_from(SOURCE).unwrap()
}

fn candidate(program: &str, new_tests: Vec<ParserTest>) -> Candidate {
    Candidate {
        source_id: source(),
        program: program.parse().unwrap(),
        new_tests,
        written_by_ai: false,
    }
}

/// Expects one event with this message, or that the record is refused.
fn expects(body: &str, message: Option<&str>) -> ParserTest {
    let events: Vec<_> = message
        .map(|message| {
            serde_json::json!({
                "event_time": "2026-01-15T10:00:00.000Z",
                "ocsf": {
                    "category_uid": 0, "class_uid": 0, "activity_id": 0, "type_uid": 0,
                    "severity_id": 1, "message": message,
                    "metadata": {
                        "version": "1.3.0", "product": {"name": "p", "vendor_name": "v"},
                    },
                },
                "unmapped": {},
            })
        })
        .into_iter()
        .collect();
    use base64::Engine;
    serde_json::from_value(serde_json::json!({
        "schema_version": 1,
        "source_id": SOURCE,
        "content_type": "text/plain",
        "received_at": "2026-01-15T10:00:00.000Z",
        "base64": base64::engine::general_purpose::STANDARD.encode(body),
        "expected_events": events,
    }))
    .unwrap()
}

struct Promotion {
    stores: Stores,
    promoter: ParserPromoter,
}

impl Promotion {
    async fn new() -> Self {
        let stores = Stores::new().await;
        let now = Timestamp::try_from("2026-01-16T09:00:00.000Z").unwrap();
        let promoter = ParserPromoter {
            kv: stores.kv.clone(),
            blobs: stores.blobs.clone(),
            clock: Arc::new(ManualClock::starting_at(&now)) as Arc<dyn Clock>,
            announcements: stores.announced.clone(),
            parse_worker: Arc::new(ProgramClient::of_stage(&built_programs(), TIME_LIMIT)),
            program: Arc::new(ProgramClient::of_decision(&built_programs(), TIME_LIMIT)),
            sandbox: sandbox(),
        };
        Self { stores, promoter }
    }

    /// Stores a raw file with these records, as Ingest does.
    async fn received(&self, bodies: &[&str]) -> RawObjectRef {
        let records: Vec<RawRecord> = (0..)
            .zip(bodies)
            .map(|(number, body)| record(SOURCE, &format!("r-{number}"), body.as_bytes()))
            .collect();
        self.stores.announce(SOURCE, records).await
    }

    async fn note_status(&self, at: &RawObjectRef, raw_object: &RawObjectRef, is_going: bool) {
        let status = serde_json::json!({
            "schema_version": 1,
            "raw_object": raw_object,
            "newest_received_at": "2026-01-15T12:00:00.000Z",
            "record_states": "w".repeat(raw_object.record_count as usize),
            "promotion_seq": 0,
            "deletion_started": is_going,
        });
        let key = kv_keys::raw_object_status(&at.source_id, &at.path);
        self.stores.write(&key, &status.to_string()).await;
    }

    async fn promote(&self, program: &str, tests: Vec<ParserTest>) -> PromotionReport {
        self.promoter
            .promote(&candidate(program, tests), Some(&person()))
            .await
            .unwrap()
    }

    /// Of a source that has no logs yet.
    async fn promote_with_a_test(&self, program: &str) -> PromotionReport {
        let tests = vec![expects("ann login", Some("login"))];
        self.promote(program, tests).await
    }

    async fn versions(&self) -> Vec<(u64, ActiveParser)> {
        let versions = versions(&*self.stores.kv, &source()).await.unwrap();
        versions
            .into_iter()
            .map(|version| (version.promotion_seq.get(), version))
            .collect()
    }
}

fn failed(report: &PromotionReport) -> Vec<&'static str> {
    let failed = report.checks.iter().filter(|check| !check.passed);
    failed.map(|check| check.check).collect()
}

fn number(promotion_seq: u64) -> Option<NonZeroU64> {
    NonZeroU64::new(promotion_seq)
}

#[tokio::test]
async fn a_parser_that_passes_every_check_goes_live_under_the_next_number() {
    let promotion = Promotion::new().await;
    promotion.received(&["ann login", "bob logout"]).await;
    let first = promotion.promote(&program("", 1), vec![]).await;
    assert_eq!((failed(&first), first.promotion_seq), (vec![], number(1)));
    let second = promotion.promote(&program(USER, 1), vec![]).await;
    assert_eq!((failed(&second), second.promotion_seq), (vec![], number(2)));
    assert_eq!(second.checks.len(), 9);

    let versions = promotion.versions().await;
    assert_eq!(versions.iter().map(|it| it.0).collect::<Vec<_>>(), [2, 1]);
    promotion.stores.run_worker().await;
    let output = promotion.stores.output().await;
    assert_eq!(output.events.len(), 2);
    assert!(output.events.iter().all(|event| event.promotion_seq == 2));
}

#[tokio::test]
async fn a_worse_parser_stays_out() {
    let promotion = Promotion::new().await;
    promotion.received(&["ann login", "bob logout", "?"]).await;
    let good = program(USER, 1);
    promotion.promote(&good, vec![]).await;

    let only_ann = good.replace("(?P<user>\\w+)", "(?P<user>ann)");
    for (worse, checks) in [
        ("no program (".to_owned(), vec!["compiles"]),
        (only_ann, vec!["recent records"]),
        (program(USER, 2), vec!["event counts"]),
        (program("", 1), vec!["fields"]),
        ("[]".to_owned(), vec!["reads something", "recent records"]),
    ] {
        let report = promotion.promote(&worse, vec![]).await;
        assert_eq!(
            (failed(&report), report.promotion_seq),
            (checks, None),
            "{worse}"
        );
    }
    assert_eq!(promotion.versions().await.len(), 1);
}

#[tokio::test]
async fn a_parser_that_loses_a_group_field_stays_out() {
    let promotion = Promotion::new().await;
    promotion.received(&["ann login"]).await;
    let with_address = |address: &str| {
        let field = format!(r#""src_endpoint": {{"ip": "{address}"}}"#);
        program(&field, 1)
    };
    promotion.promote(&with_address("192.0.2.1"), vec![]).await;
    // The field is still there, but nothing can be grouped by it.
    let report = promotion
        .promote(&with_address("not an address"), vec![])
        .await;
    assert_eq!(
        (failed(&report), report.promotion_seq),
        (vec!["fields"], None)
    );
}

#[tokio::test]
async fn a_raw_file_that_is_being_deleted_is_left_alone() {
    let promotion = Promotion::new().await;
    let reference = promotion.received(&["ann login"]).await;
    promotion.note_status(&reference, &reference, true).await;
    let promoter = &promotion.promoter;
    assert_eq!(promoter.replay(&source(), 1).await.unwrap(), 0);
}

/// Every other check would pass, because there is nothing to find a mistake with.
#[tokio::test]
async fn a_parser_that_was_tried_on_nothing_stays_out() {
    let promotion = Promotion::new().await;
    for tests in [vec![], vec![expects("?", None)]] {
        let report = promotion.promote("[]", tests).await;
        assert_eq!(
            (failed(&report), report.promotion_seq),
            (vec!["reads something"], None)
        );
    }
}

#[tokio::test]
async fn a_test_that_was_added_once_binds_every_later_parser() {
    let promotion = Promotion::new().await;
    let good = program(USER, 1);
    let tests = vec![expects("ann login", Some("login")), expects("?", None)];
    let wrong = vec![expects("ann login", Some("other"))];
    let report = promotion.promote(&good, wrong).await;
    assert_eq!(
        (failed(&report), report.promotion_seq),
        (vec!["new tests"], None)
    );
    let kv = &*promotion.stores.kv;
    assert_eq!(parser_tests(kv, &source()).await.unwrap(), []);

    promotion.promote(&good, tests).await;
    assert_eq!(parser_tests(kv, &source()).await.unwrap().len(), 2);

    // There are no raw files, so only the tests can find these mistakes.
    for worse in [
        good.replace("found.text", "found.user"),
        good.replace("\"message\": found.text,", ""),
        // It also reads the record that must be refused.
        good.replace(
            "(?P<user>\\w+) (?P<text>\\w+)",
            "(?P<user>\\w+|\\?) ?(?P<text>\\w*)",
        ),
    ] {
        let report = promotion.promote(&worse, vec![]).await;
        assert_eq!(
            (failed(&report), report.promotion_seq),
            (vec!["old tests"], None)
        );
    }
    // The same record cannot get an easier test, because the old one stays.
    let easier = vec![expects("ann login", Some("ann"))];
    let swapped = good.replace("found.text", "found.user");
    let report = promotion.promote(&swapped, easier).await;
    assert_eq!(failed(&report), ["old tests"]);
}

#[tokio::test]
async fn an_older_version_comes_back_under_a_new_number() {
    let promotion = Promotion::new().await;
    promotion.promote_with_a_test(&program("", 1)).await;
    promotion.promote_with_a_test(&program(USER, 1)).await;
    let promoter = &promotion.promoter;
    let number_1 = number(1).unwrap();
    let back = promoter
        .roll_back(&source(), number_1, &person())
        .await
        .unwrap();
    assert_eq!(Some(back), number(3));

    let versions = promotion.versions().await;
    assert_eq!(
        versions.iter().map(|it| it.0).collect::<Vec<_>>(),
        [3, 2, 1]
    );
    assert_eq!(versions[0].1.program, versions[2].1.program);
    assert_eq!(versions[0].1.restores, Some(number_1));
    assert_eq!(versions[0].1.promoted_by, Some(person()));

    let unknown = promoter
        .roll_back(&source(), number(9).unwrap(), &person())
        .await;
    let Err(PromotionError::Interface(error)) = unknown else {
        panic!("{unknown:?}");
    };
    assert_eq!(error.kind, ErrorKind::NotFound);
}

/// Each number belongs to one parser, or else Storage could not tell which events are newer.
#[tokio::test]
async fn of_two_promotions_at_once_one_wins() {
    let promotion = Promotion::new().await;
    promotion.promote_with_a_test(&program("", 1)).await;
    let (one, two) = (
        candidate(&program(USER, 1), vec![]),
        candidate(&program(r#""status": found.user"#, 1), vec![]),
    );
    let promoter = &promotion.promoter;
    let (one, two) = tokio::join!(promoter.promote(&one, None), promoter.promote(&two, None));
    let (won, lost): (Vec<_>, Vec<_>) = [one, two].into_iter().partition(Result::is_ok);
    let promoted = won.into_iter().map(|report| report.unwrap().promotion_seq);
    assert_eq!(promoted.collect::<Vec<_>>(), [number(2)]);
    let Some(Err(PromotionError::Interface(error))) = lost.into_iter().next() else {
        panic!("both won");
    };
    assert_eq!(error.kind, ErrorKind::Conflict);
    assert_eq!(promotion.versions().await.len(), 2);
}

/// At any point of a promotion, the older versions and the tests are all there.
#[tokio::test]
async fn a_stopped_promotion_leaves_a_parser_that_works() {
    let promotion = Promotion::new().await;
    promotion.promote_with_a_test(&program("", 1)).await;
    let before = promotion.versions().await;
    // As if the process ended between keeping version 1 and activating version 2.
    let (_, first) = &before[0];
    let key = kv_keys::older_parser(&source(), first.promotion_seq);
    let value = serde_json::to_string(first).unwrap();
    promotion
        .stores
        .kv
        .put_if_absent(&key, &value, None)
        .await
        .unwrap();
    assert_eq!(promotion.versions().await, before);
    let report = promotion.promote_with_a_test(&program(USER, 1)).await;
    assert_eq!(report.promotion_seq, number(2));
    assert_eq!(promotion.versions().await.len(), 2);
}

#[tokio::test]
async fn a_replay_gives_the_same_events_a_newer_version() {
    let promotion = Promotion::new().await;
    promotion.received(&["ann login", "bob logout", "?"]).await;
    promotion.promote(&program("", 1), vec![]).await;
    promotion.stores.run_worker().await;
    let before = promotion.stores.output().await;
    promotion.promote(&program(USER, 1), vec![]).await;
    let promoter = &promotion.promoter;
    assert_eq!(promoter.replay(&source(), 0).await.unwrap(), 0);
    assert_eq!(promoter.replay(&source(), 1).await.unwrap(), 1);
    promotion.stores.run_worker().await;
    let after = promotion.stores.output().await;

    assert_eq!(before.batches[0].is_replay, None);
    assert_eq!(after.batches[0].is_replay, Some(true));
    let versions = |output: &Output| -> Vec<_> {
        let failures = output.batches.iter();
        failures
            .map(|it| (it.promotion_seq, it.failure_count))
            .collect()
    };
    assert_eq!(
        (versions(&before), versions(&after)),
        (vec![(1, 1)], vec![(2, 1)])
    );
    let ids = |events: &[siem_contracts::Event]| -> Vec<_> {
        let ids = events.iter().map(|event| event.event_id.clone());
        ids.collect()
    };
    assert_eq!(ids(&before.events), ids(&after.events));
    assert!(before.events.iter().all(|event| event.entities.is_empty()));
    assert!(
        after
            .events
            .iter()
            .all(|event| event.promotion_seq == 2 && !event.entities.is_empty())
    );
}

/// The raw file is damaged, so nobody can say what the new parser does with it.
#[tokio::test]
async fn a_raw_file_that_cannot_be_read_stops_the_promotion() {
    let promotion = Promotion::new().await;
    let good = promotion.received(&["ann login"]).await;
    let mut damaged = good.clone();
    damaged.sha256 = "0".repeat(64).parse().unwrap();
    promotion.note_status(&good, &damaged, false).await;
    let report = promotion.promote_with_a_test(&program(USER, 1)).await;
    assert_eq!(
        (failed(&report), report.promotion_seq),
        (vec!["no silent loss"], None)
    );
}

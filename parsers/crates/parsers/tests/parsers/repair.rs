//! How a model repairs a parser, with the proved programs `parser_repairer`, `parser_promotion` and `parse_worker`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use decision_programs::{ProgramClient, built_programs};
use parsers::{
    Candidate, ParserPromoter, ParserRepairer, RepairReport, UnreadLogs, parser_tests,
    unread_logs_of, versions, waiting_proposals,
};
use serde_json::{Value, json};
use siem_contracts::interfaces::{BlobPage, BlobStore, Kv, ModelGateway, Queue, SendFailure};
use siem_contracts::settings::{find_with_version, save_record};
use siem_contracts::testing::{
    FakeBudget, FakeModelGateway, FaultTiming, ManualClock, MemoryBlobStore, MemoryKv, MemoryQueue,
};
use siem_contracts::{
    ActiveParser, Alert, BlobPath, ErrorKind, Microusd, ModelOutcome, ModelRequest, ModelTask,
    ParserAcceptanceSetting, ParserProposal, Result, SourceId, SourceScope, kv_keys,
};

use crate::promotion::person;
use crate::sandbox::sandbox;
use crate::stores::{Stores, TIME_LIMIT, record, take_all};

pub const SOURCE: &str = "app";
const HALF_AN_HOUR_MS: i64 = 30 * 60 * 1000;
const READS_LOGINS: &str = r"^login (?P<text>\w+)$";
const READS_ALL: &str = r"^(login|logout) (?P<text>\w+)$";

fn program(pattern: &str) -> String {
    format!(
        r#"found = parse_regex!(.body, r'{pattern}')
[{{
    "event_time": parse_timestamp!("2026-01-15T10:00:00Z", "%+"),
    "ocsf": {{
        "category_uid": 0, "class_uid": 0, "activity_id": 0, "type_uid": 0, "severity_id": 1,
        "metadata": {{"version": "1.3.0", "product": {{"name": "p", "vendor_name": "v"}}}},
        "message": found.text
    }},
    "unmapped": {{}},
}}]"#
    )
}

fn proposal(pattern: &str, expected_message: &str) -> Value {
    let field = json!({ "event": 0, "path": "ocsf.message", "value": expected_message });
    json!({
        "action": "propose",
        "program": program(pattern),
        "expectations": [{ "sample": 0, "events": 1, "fields": [field] }],
        "answer_to_reviewer": "",
    })
}

pub fn source() -> SourceId {
    SOURCE.parse().unwrap()
}

pub struct Repair {
    pub stores: Arc<Stores>,
    pub clock: Arc<ManualClock>,
    pub model: Arc<FakeModelGateway>,
    alerts: Arc<MemoryQueue>,
    pub repairer: ParserRepairer,
}

impl Repair {
    /// The source has a parser that reads only logins.
    pub async fn new() -> Self {
        let stores = Arc::new(Stores::new().await);
        stores.set_parser(SOURCE, 1, &program(READS_LOGINS)).await;
        let clock = stores.clock.clone();
        // A day after the logs.
        clock.advance_ms(33 * 60 * 60 * 1000);
        let model = Arc::new(FakeModelGateway::new(Arc::<FakeBudget>::default()));
        let alerts = Arc::<MemoryQueue>::default();
        let promoter = ParserPromoter {
            kv: stores.kv.clone(),
            blobs: stores.blobs.clone(),
            clock: clock.clone(),
            announcements: stores.announced.clone(),
            parse_worker: Arc::new(ProgramClient::of_stage(&built_programs(), TIME_LIMIT)),
            program: Arc::new(ProgramClient::of_decision(&built_programs(), TIME_LIMIT)),
            sandbox: sandbox(),
        };
        let repairer = ParserRepairer {
            kv: stores.kv.clone(),
            models: model.clone(),
            promoter: Arc::new(promoter),
            alerts: alerts.clone(),
            clock: clock.clone(),
            program: Arc::new(ProgramClient::of_stage(&built_programs(), TIME_LIMIT)),
        };
        Self {
            stores,
            clock,
            model,
            alerts,
            repairer,
        }
    }

    pub async fn receive(&self, bodies: &[&str]) {
        let records = (0..)
            .zip(bodies)
            .map(|(number, body)| record(SOURCE, &format!("r-{number}"), body.as_bytes()));
        self.stores.announce(SOURCE, records.collect()).await;
        self.stores.run_worker().await;
    }

    pub fn plan(&self, answer: Value) {
        let output = serde_json::from_value(json!({ "answer": answer })).unwrap();
        self.model
            .plan_output(ModelTask::ParserRepair, output, Microusd(1));
    }

    pub fn plan_review(&self, review: Value) {
        let output = serde_json::from_value(json!({ "review": review })).unwrap();
        self.model
            .plan_output(ModelTask::ParserReview, output, Microusd(1));
    }

    /// The source is one that needs a person less often than the others.
    pub async fn accept_from(&self, confidence: &str) {
        let setting = json!({
            "schema_version": 1,
            "scope": { "kind": "source", "source_id": SOURCE },
            "automatic_from": confidence,
        });
        let setting: ParserAcceptanceSetting = serde_json::from_value(setting).unwrap();
        let key = kv_keys::parser_acceptance(&SourceScope::Source(source()));
        save_record(&*self.stores.kv, &key, &setting).await.unwrap();
    }

    async fn waiting(&self) -> Vec<ParserProposal> {
        waiting_proposals(&*self.stores.kv, &source())
            .await
            .unwrap()
    }

    /// What the model saw with question `number`.
    pub fn shown(&self, number: usize) -> String {
        let requests = self.model.requests();
        let entries = requests[number].input.untrusted.iter();
        let texts: Vec<_> = entries
            .map(|it| format!("{}: {}", *it.label, it.content))
            .collect();
        texts.join("\n")
    }

    pub async fn repair(&self) -> RepairReport {
        self.repairer.repair_waiting().await.unwrap()
    }

    pub async fn unread(&self) -> Option<UnreadLogs> {
        unread_logs_of(&*self.stores.kv, &source()).await.unwrap()
    }

    pub async fn active(&self) -> ActiveParser {
        let all = versions(&*self.stores.kv, &source()).await.unwrap();
        all.into_iter().next().unwrap()
    }

    pub async fn alerts(&self) -> Vec<Alert> {
        take_all(&self.alerts).await
    }

    async fn promote_by_hand(&self, pattern: &str) {
        promote_by_hand(&self.repairer.promoter, pattern).await;
    }
}

async fn promote_by_hand(promoter: &ParserPromoter, pattern: &str) {
    let candidate = Candidate {
        source_id: source(),
        program: program(pattern).parse().unwrap(),
        new_tests: Vec::new(),
        written_by_ai: false,
    };
    let report = promoter.promote(&candidate, None).await.unwrap();
    assert!(report.promotion_seq.is_some(), "{report:?}");
}

pub fn agrees(confidence: &str) -> Value {
    json!({ "action": "agree", "confidence": confidence, "remarks": "look at the user" })
}

fn objects() -> Value {
    json!({ "action": "object", "objections": ["the action is missing"] })
}

pub const UP_TO_DATE: RepairReport = RepairReport {
    up_to_date: 1,
    still_waiting: 0,
};
pub const WAITING: RepairReport = RepairReport {
    up_to_date: 0,
    still_waiting: 1,
};

#[tokio::test]
async fn a_repaired_parser_reads_the_old_logs_again() {
    let repair = Repair::new().await;
    repair.receive(&["login alice", "logout bob"]).await;
    let unread = repair.unread().await.unwrap();
    assert_eq!((unread.oldest_seq, unread.causes.len()), (1, 1));
    repair.stores.output().await;

    repair.accept_from("high").await;
    repair.plan(proposal(READS_ALL, "bob"));
    repair.plan_review(agrees("high"));
    assert_eq!(repair.repair().await, UP_TO_DATE);

    let active = repair.active().await;
    assert_eq!(active.promotion_seq.get(), 2);
    assert_eq!(active.written_by_ai, Some(true));
    let tests = parser_tests(&*repair.stores.kv, &source()).await.unwrap();
    assert_eq!(tests.len(), 1);
    assert_eq!(tests[0].expected_events[0].ocsf.extra["message"], "bob");
    repair.stores.run_worker().await;
    let output = repair.stores.output().await;
    let messages: Vec<_> = output
        .events
        .iter()
        .map(|it| &it.ocsf.extra["message"])
        .collect();
    assert_eq!(messages, ["alice", "bob"]);
    assert_eq!(output.batches[0].is_replay, Some(true));
    assert_eq!(repair.unread().await, None);

    let alerts = repair.alerts().await;
    assert_eq!(alerts.len(), 1);
    assert_eq!(
        alerts[0].title.as_str(),
        "app has a new version of its parser"
    );
    assert!(alerts[0].body.contains("AI wrote it"));
    assert_eq!(repair.repair().await, RepairReport::default());
}

#[tokio::test]
async fn a_model_hears_what_was_wrong_and_gives_up_after_four_tries() {
    let repair = Repair::new().await;
    repair.receive(&["logout bob"]).await;
    repair.plan(json!({ "action": "something else" }));
    repair.plan(proposal(r"^nothing (?P<text>\w+)$", "bob"));
    repair.plan(proposal(r"^nothing (?P<text>\w+)$", "bob"));
    repair.plan(proposal(READS_ALL, "alice"));
    assert_eq!(repair.repair().await, WAITING);

    assert_eq!(repair.model.requests().len(), 4);
    let shown = |number: usize| repair.shown(number);
    assert!(shown(0).contains("logout bob"));
    assert!(!shown(0).contains("alice"));
    assert!(!shown(1).contains("refused"));
    assert!(shown(2).contains("^nothing") && shown(2).contains("sample 0: function call error"));

    assert_eq!(repair.active().await.promotion_seq.get(), 1);
    let alerts = repair.alerts().await;
    assert_eq!(alerts.len(), 1);
    assert!(
        !alerts[0].body.contains("bob"),
        "alerts hold no log content"
    );
    let given_up = repair.unread().await.unwrap().causes[0].given_up.clone();
    let expected = "ocsf.message of event 0 is bob, and the expectation is alice";
    assert!(given_up.unwrap().contains(expected));

    repair.clock.advance_ms(HALF_AN_HOUR_MS);
    assert_eq!(repair.repair().await, WAITING);
    assert_eq!(repair.model.requests().len(), 4, "it was asked again");
    assert_eq!(repair.alerts().await, []);
}

/// The author hears the objection, and the reviewer hears the answer.
#[tokio::test]
async fn the_author_and_the_reviewer_talk_until_they_agree() {
    let repair = Repair::new().await;
    repair.accept_from("medium").await;
    repair.receive(&["logout bob"]).await;
    repair.plan(proposal(READS_ALL, "bob"));
    repair.plan_review(objects());
    let mut answer = proposal(READS_ALL, "bob");
    answer["answer_to_reviewer"] = "OCSF has no place for it".into();
    repair.plan(answer);
    repair.plan_review(agrees("medium"));
    assert_eq!(repair.repair().await, UP_TO_DATE);
    assert_eq!(repair.active().await.promotion_seq.get(), 2);

    let requests = repair.model.requests();
    let tasks: Vec<_> = requests.iter().map(|it| it.purpose).collect();
    let (author, reviewer) = (ModelTask::ParserRepair, ModelTask::ParserReview);
    assert_eq!(tasks, [author, reviewer, author, reviewer]);
    assert_eq!(requests[1].not_by.as_ref().unwrap().as_str(), "planned");
    assert!(repair.shown(1).contains("events of sample 0"));
    assert!(!repair.shown(1).contains("your last objections"));
    assert!(repair.shown(2).contains("the action is missing"));
    assert!(repair.shown(3).contains("the action is missing"));
    assert!(repair.shown(3).contains("OCSF has no place for it"));
}

#[tokio::test]
async fn a_parser_waits_for_a_person_if_the_reviewer_is_not_sure_enough() {
    for (setting, confidence) in [
        (None, "high"),
        (Some("never"), "high"),
        (Some("high"), "medium"),
        (Some("medium"), "low"),
    ] {
        let repair = Repair::new().await;
        if let Some(setting) = setting {
            repair.accept_from(setting).await;
        }
        repair.receive(&["logout bob"]).await;
        repair.plan(proposal(READS_ALL, "bob"));
        repair.plan_review(agrees(confidence));
        assert_eq!(repair.repair().await, WAITING);
        assert_eq!(repair.active().await.promotion_seq.get(), 1, "{setting:?}");
        let waiting = repair.waiting().await;
        let review = waiting[0].review.as_ref().unwrap();
        assert!(review.agrees);
        assert_eq!(review.confidence.to_string(), confidence);
        assert_eq!(review.remarks, "look at the user");
        let alerts = repair.alerts().await;
        assert_eq!(alerts.len(), 1);
        assert_eq!(
            alerts[0].title.as_str(),
            "A new parser for app waits for you"
        );
        assert!(!alerts[0].body.contains("bob"));

        repair.clock.advance_ms(HALF_AN_HOUR_MS);
        assert_eq!(repair.repair().await, WAITING);
        assert_eq!(repair.model.requests().len(), 2, "it was asked again");
    }
}

/// Even if every agreement would be enough.
#[tokio::test]
async fn a_parser_waits_for_a_person_if_the_reviewer_never_agrees_or_never_answers() {
    let repair = Repair::new().await;
    repair.accept_from("low").await;
    repair.receive(&["logout bob"]).await;
    for _ in 0..4 {
        repair.plan(proposal(READS_ALL, "bob"));
        repair.plan_review(objects());
    }
    assert_eq!(repair.repair().await, WAITING);
    assert_eq!(repair.model.requests().len(), 8);
    let waiting = repair.waiting().await;
    let review = waiting[0].review.as_ref().unwrap();
    assert!(!review.agrees);
    assert_eq!(review.remarks, "- the action is missing");
    assert_eq!(repair.active().await.promotion_seq.get(), 1);

    let unreadable = json!({ "action": "agree", "confidence": "certain", "remarks": "" });
    for review in [None, Some(unreadable)] {
        let repair = Repair::new().await;
        repair.accept_from("low").await;
        repair.receive(&["logout bob"]).await;
        repair.plan(proposal(READS_ALL, "bob"));
        match review {
            Some(review) => repair.plan_review(review),
            None => repair.model.remove_models(ModelTask::ParserReview),
        }
        assert_eq!(repair.repair().await, WAITING);
        assert_eq!(repair.waiting().await[0].review, None);
        assert_eq!(repair.active().await.promotion_seq.get(), 1);
    }
}

#[tokio::test]
async fn a_person_accepts_or_rejects_a_waiting_parser() {
    let repair = Repair::new().await;
    repair.receive(&["logout bob"]).await;
    repair.plan(proposal(READS_ALL, "bob"));
    repair.plan_review(agrees("high"));
    assert_eq!(repair.repair().await, WAITING);
    let promoter = &repair.repairer.promoter;
    let fingerprint = repair.waiting().await[0].fingerprint.clone();

    let report = promoter
        .accept_proposal(&source(), &fingerprint, &person())
        .await;
    assert!(report.unwrap().promotion_seq.is_some());
    let active = repair.active().await;
    assert_eq!(active.written_by_ai, Some(true));
    assert_eq!(active.promoted_by, Some(person()));
    assert_eq!(repair.waiting().await, [], "it is live");
    let again = promoter
        .accept_proposal(&source(), &fingerprint, &person())
        .await;
    assert!(again.is_err(), "it went live twice");
    repair.clock.advance_ms(HALF_AN_HOUR_MS);
    assert_eq!(repair.repair().await, UP_TO_DATE);
    repair.stores.run_worker().await;
    assert_eq!(repair.unread().await, None);

    let repair = Repair::new().await;
    repair.receive(&["logout bob"]).await;
    repair.plan(proposal(READS_ALL, "bob"));
    repair.plan_review(agrees("high"));
    assert_eq!(repair.repair().await, WAITING);
    let promoter = &repair.repairer.promoter;
    for _ in 0..2 {
        let rejected = promoter.reject_proposal(&source(), &fingerprint).await;
        rejected.unwrap();
    }
    assert_eq!(repair.waiting().await, []);
    assert!(repair.unread().await.is_some(), "the logs were forgotten");
}

#[tokio::test]
async fn a_waiting_parser_is_outdated_once_another_one_is_live() {
    let repair = Repair::new().await;
    repair.receive(&["logout bob"]).await;
    repair.plan(proposal(READS_ALL, "bob"));
    repair.plan_review(agrees("high"));
    assert_eq!(repair.repair().await, WAITING);
    assert_eq!(repair.waiting().await.len(), 1);
    repair.promote_by_hand(READS_ALL).await;
    assert_eq!(repair.waiting().await, []);
}

#[tokio::test]
async fn a_hopeless_log_does_not_stop_the_repair_of_others() {
    let repair = Repair::new().await;
    let gives_two_errors = format!(
        "if starts_with(string!(.body), \"damaged\") {{ parse_json!(.body) }}\n{}",
        program(READS_LOGINS)
    );
    repair.stores.set_parser(SOURCE, 1, &gives_two_errors).await;
    repair.receive(&["damaged", "logout bob"]).await;
    assert_eq!(repair.unread().await.unwrap().causes.len(), 2);
    repair.plan(json!({ "action": "give_up", "reason": "it is no log" }));
    assert_eq!(repair.repair().await, WAITING);
    assert_eq!(repair.repair().await, WAITING, "it is too early");
    assert_eq!(repair.model.requests().len(), 1);
    repair.clock.advance_ms(HALF_AN_HOUR_MS);
    let causes = repair.unread().await.unwrap().causes;
    let given_up = causes.iter().filter(|cause| cause.given_up.is_some());
    assert_eq!(given_up.count(), 1);

    let reads_everything = format!(
        "if string!(.body) == \"damaged\" {{ .body = \"logout damaged\" }}\n{}",
        program(READS_ALL)
    );
    let other = causes
        .iter()
        .find(|cause| cause.given_up.is_none())
        .unwrap();
    let expected = match other.error.contains("parse_json") {
        true => "damaged",
        false => "bob",
    };
    let mut answer = proposal(READS_ALL, expected);
    answer["program"] = reads_everything.into();
    repair.accept_from("low").await;
    repair.plan(answer);
    repair.plan_review(agrees("low"));
    assert_eq!(repair.repair().await, UP_TO_DATE);
    assert_eq!(repair.active().await.promotion_seq.get(), 2);
}

#[tokio::test]
async fn a_parser_of_a_person_gets_the_unread_logs_too() {
    let repair = Repair::new().await;
    repair.receive(&["logout bob"]).await;
    repair.promote_by_hand(READS_ALL).await;
    assert_eq!(repair.repair().await, UP_TO_DATE);
    assert_eq!(repair.model.requests().len(), 0);
    repair.stores.output().await;
    repair.stores.run_worker().await;
    assert_eq!(repair.stores.output().await.events.len(), 1);
    assert!(
        repair.alerts().await[0]
            .body
            .contains("A person put it live")
    );
}

#[tokio::test]
async fn a_new_parser_that_fails_too_is_repaired_next() {
    let repair = Repair::new().await;
    repair.receive(&["logout bob", "restart now"]).await;
    repair.promote_by_hand(READS_ALL).await;
    assert_eq!(repair.repair().await, UP_TO_DATE);
    repair.stores.run_worker().await;
    let unread = repair.unread().await.unwrap();
    assert_eq!((unread.oldest_seq, unread.newest_seq), (2, 2));

    repair.clock.advance_ms(HALF_AN_HOUR_MS);
    repair.accept_from("high").await;
    repair.plan(proposal(r"^(login|logout|restart) (?P<text>\w+)$", "now"));
    repair.plan_review(agrees("high"));
    assert_eq!(repair.repair().await, UP_TO_DATE);
    repair.stores.run_worker().await;
    assert_eq!(repair.unread().await, None);
}

/// The model says that this is all, and only the log itself shows that it is not.
#[tokio::test]
async fn a_model_cannot_leave_out_a_part_of_a_log() {
    const FORGETS_WHAT_HAPPENED: &str = r"^\w+ (?P<text>\w+)$";
    let repair = Repair::new().await;
    repair.receive(&["logout bob"]).await;
    for _ in 0..4 {
        repair.plan(proposal(FORGETS_WHAT_HAPPENED, "bob"));
    }
    assert_eq!(repair.repair().await, WAITING);
    assert_eq!(repair.active().await.promotion_seq.get(), 1);
    let cause = &repair.unread().await.unwrap().causes[0];
    let reason = cause.given_up.as_ref().unwrap();
    assert!(reason.contains("nothing left out"), "{reason}");
    assert!(reason.ends_with("does not name them: logout"), "{reason}");

    // A person may.
    repair.promote_by_hand(FORGETS_WHAT_HAPPENED).await;
}

#[tokio::test]
async fn a_source_waits_for_a_model_or_a_parser_without_losing_time() {
    let repair = Repair::new().await;
    repair.model.remove_models(ModelTask::ParserRepair);
    repair.receive(&["logout bob"]).await;
    assert_eq!(repair.repair().await, WAITING);
    assert_eq!(repair.alerts().await, []);
    // Nothing was claimed, so this is not too early.
    repair.promote_by_hand(READS_ALL).await;
    assert_eq!(repair.repair().await, UP_TO_DATE);
}

#[tokio::test]
async fn a_large_log_is_left_to_a_person() {
    let repair = Repair::new().await;
    repair.receive(&[&"x".repeat(20_000)]).await;
    assert_eq!(repair.repair().await, WAITING);
    assert_eq!(repair.model.requests().len(), 0);
    assert_eq!(repair.alerts().await.len(), 1);
    let cause = &repair.unread().await.unwrap().causes[0];
    assert!(cause.given_up.as_ref().unwrap().contains("larger than"));
}

/// Otherwise the logs would be forgotten, because nothing else reads them again.
#[tokio::test]
async fn a_source_still_waits_if_nobody_could_be_told() {
    let repair = Repair::new().await;
    repair.receive(&["logout bob"]).await;
    repair.accept_from("high").await;
    repair.plan(proposal(READS_ALL, "bob"));
    repair.plan_review(agrees("high"));
    repair
        .alerts
        .faults
        .fail_next("queue.send", ErrorKind::Retryable, FaultTiming::Before);
    assert_eq!(repair.repair().await, WAITING);
    assert!(repair.unread().await.is_some());
    repair.clock.advance_ms(HALF_AN_HOUR_MS);
    assert_eq!(repair.repair().await, UP_TO_DATE);
    assert_eq!(repair.model.requests().len(), 2);
    assert_eq!(repair.alerts().await.len(), 1);
}

/// Puts a newer parser live as soon as the worker has read a raw file with the old one.
struct PromotesMeanwhile {
    inner: Arc<MemoryBlobStore>,
    kv: Arc<MemoryKv>,
    is_done: AtomicBool,
}

#[async_trait]
impl BlobStore for PromotesMeanwhile {
    async fn put_new(&self, path: &BlobPath, bytes: &[u8]) -> Result<()> {
        if !self.is_done.swap(true, Ordering::Relaxed) {
            let key = kv_keys::active_parser(&source());
            let (mut parser, version) = find_with_version::<ActiveParser>(&*self.kv, &key)
                .await?
                .unwrap();
            parser.promotion_seq = 2.try_into().unwrap();
            parser.program = program(READS_ALL).parse().unwrap();
            let parser = serde_json::to_string(&parser).unwrap();
            self.kv
                .compare_and_set(&key, &version, &parser, None)
                .await?;
        }
        self.inner.put_new(path, bytes).await
    }

    async fn get(&self, path: &BlobPath) -> Result<Vec<u8>> {
        self.inner.get(path).await
    }

    async fn get_range(&self, path: &BlobPath, offset: u64, length: u64) -> Result<Vec<u8>> {
        self.inner.get_range(path, offset, length).await
    }

    async fn delete(&self, path: &BlobPath) -> Result<()> {
        self.inner.delete(path).await
    }

    async fn list(&self, prefix: &str, page: Option<&str>, limit: usize) -> Result<BlobPage> {
        self.inner.list(prefix, page, limit).await
    }
}

/// A person puts a parser live while the reviewer reads the one of the author.
struct DecidesMeanwhile {
    inner: Arc<FakeModelGateway>,
    promoter: Arc<ParserPromoter>,
}

#[async_trait]
impl ModelGateway for DecidesMeanwhile {
    async fn complete(&self, request: &ModelRequest) -> Result<ModelOutcome> {
        if request.purpose == ModelTask::ParserReview {
            promote_by_hand(&self.promoter, READS_ALL).await;
        }
        self.inner.complete(request).await
    }

    async fn can_ask(&self, request: &ModelRequest) -> Result<bool> {
        self.inner.can_ask(request).await
    }
}

/// The model has not seen the parser of the person, so it must not replace it.
#[tokio::test]
async fn a_parser_of_a_person_is_never_replaced_by_one_that_was_made_from_an_older_one() {
    let mut repair = Repair::new().await;
    repair.repairer.models = Arc::new(DecidesMeanwhile {
        inner: repair.model.clone(),
        promoter: repair.repairer.promoter.clone(),
    });
    repair.accept_from("low").await;
    repair.receive(&["logout bob"]).await;
    repair.plan(proposal(READS_ALL, "bob"));
    repair.plan_review(agrees("high"));
    assert_eq!(repair.repair().await, WAITING);
    let active = repair.active().await;
    assert_eq!(active.promotion_seq.get(), 2);
    assert_eq!(active.written_by_ai, None);
    repair.clock.advance_ms(HALF_AN_HOUR_MS);
    assert_eq!(repair.repair().await, UP_TO_DATE);
}

/// The worker reads the raw files again before the repairer has told people about it.
struct WorksMeanwhile {
    inner: Arc<MemoryQueue>,
    stores: Arc<Stores>,
}

#[async_trait]
impl Queue for WorksMeanwhile {
    async fn send(&self, body: &str) -> Result<()> {
        self.stores.run_worker().await;
        self.inner.send(body).await
    }

    async fn send_batch(&self, bodies: &[String]) -> Result<Vec<SendFailure>> {
        self.inner.send_batch(bodies).await
    }
}

#[tokio::test]
async fn what_the_new_parser_cannot_read_during_the_repair_still_waits() {
    let mut repair = Repair::new().await;
    repair.repairer.alerts = Arc::new(WorksMeanwhile {
        inner: repair.alerts.clone(),
        stores: repair.stores.clone(),
    });
    repair.receive(&["logout bob", "restart now"]).await;
    repair.promote_by_hand(READS_ALL).await;
    assert_eq!(repair.repair().await, UP_TO_DATE);
    let unread = repair.unread().await.expect("a log is still unread");
    assert_eq!((unread.oldest_seq, unread.newest_seq), (2, 2));
}

/// The replay for the newer parser can be over by then, so nothing else would read the raw file again.
#[tokio::test]
async fn a_raw_file_that_was_read_by_an_outdated_parser_is_read_again() {
    let mut repair = Repair::new().await;
    let stores = Arc::get_mut(&mut repair.stores).unwrap();
    stores.worker.rows.files.blobs = Arc::new(PromotesMeanwhile {
        inner: stores.blobs.clone(),
        kv: stores.kv.clone(),
        is_done: AtomicBool::new(false),
    });
    repair.receive(&["logout bob"]).await;
    let output = repair.stores.output().await;
    assert_eq!(output.failures, []);
    assert_eq!(output.events.len(), 1);
    assert_eq!(output.events[0].promotion_seq, 2);
}

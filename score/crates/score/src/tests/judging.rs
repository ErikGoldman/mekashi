use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use decision_programs::{ProgramClient, built_programs};
use serde_json::json;
use siem_contracts::identity::sha256;
use siem_contracts::interfaces::{Clock, Queue};
use siem_contracts::testing::{
    Chaos, Coverage, Faults, Faulty, ManualClock, MemoryKv, MemoryQueue,
};
use siem_contracts::{CaseChange, CaseHistory, CaseRequest, Id, Sha256, Verdict, VerdictLabel};

use super::{NOW, sent};
use crate::{CaseStatus, CaseStatuses, VerdictRecorder, case_status};

struct Desk {
    clock: Arc<ManualClock>,
    kv: Arc<MemoryKv>,
    case_history: Arc<MemoryQueue>,
    verdicts: Arc<MemoryQueue>,
}

impl Desk {
    fn new() -> Self {
        let clock = Arc::new(ManualClock::starting_at(&NOW.parse().unwrap()));
        Self {
            kv: Arc::new(MemoryKv::new(clock.clone())),
            case_history: Arc::default(),
            verdicts: Arc::default(),
            clock,
        }
    }

    fn statuses(&self, chaos: &Arc<Chaos>) -> CaseStatuses {
        let faults = |name| Faults::random(chaos.clone(), name);
        CaseStatuses {
            kv: Arc::new(Faulty::with_faults(self.kv.clone(), faults("kv"))),
            case_history: Arc::new(Faulty::with_faults(
                self.case_history.clone(),
                faults("case_history"),
            )),
            clock: self.clock.clone(),
            program: Arc::new(ProgramClient::of_decision(
                &built_programs(),
                Duration::from_secs(20),
            )),
        }
    }

    async fn status(&self) -> CaseStatus {
        let status = case_status(&*self.kv, &case_id()).await.unwrap();
        status.unwrap_or_default()
    }

    /// Later than any other verdict.
    fn verdict(&self, changes_seen: u64) -> Verdict {
        self.clock.advance_ms(1);
        serde_json::from_value(json!({
            "schema_version": 1, "trace_id": "0".repeat(32), "case_id": case_id(), "user": "a person",
            "decided_at": self.clock.now(), "label": "false_positive", "note": "a test",
            "changes_seen": changes_seen,
        }))
        .unwrap()
    }

    async fn changes(&self) -> Vec<CaseChange> {
        let history: Vec<CaseHistory> = sent(&self.case_history).await;
        history.iter().map(|change| change.change).collect()
    }
}

fn calm() -> Arc<Chaos> {
    Arc::new(Chaos::new(0, 0, Coverage::default()))
}

fn case_id() -> Id {
    "0".repeat(32).parse().unwrap()
}

fn request(signals: impl IntoIterator<Item = u64>) -> CaseRequest {
    let ids = signals.into_iter().map(|it| sha256(&it.to_le_bytes()));
    serde_json::from_value(json!({
        "schema_version": 1, "trace_id": "0".repeat(32), "case_id": case_id(),
        "signal_ids": ids.collect::<Vec<_>>(), "entities": [{ "type": "user", "value": "alice" }],
        "score": 60, "reason": "Signals about a user", "priority": "normal",
    }))
    .unwrap()
}

#[tokio::test]
async fn a_verdict_closes_a_case_and_a_new_signal_opens_it_again() {
    use CaseChange::{Closed, Reopened, VerdictRecorded};
    let desk = Desk::new();
    let statuses = desk.statuses(&calm());
    statuses.note_signals(&request([1, 2])).await.unwrap();
    let verdict = desk.verdict(1);
    statuses.judge(&verdict).await.unwrap();
    let status = desk.status().await;
    assert!(status.is_closed);
    assert_eq!(status.verdict, Some(verdict));

    // A person can change the verdict. The case is still closed.
    statuses.judge(&desk.verdict(1)).await.unwrap();
    // Another group of the case names a signal that is known already.
    statuses.note_signals(&request([2])).await.unwrap();
    assert!(desk.status().await.is_closed);
    statuses.note_signals(&request([2, 3])).await.unwrap();
    let status = desk.status().await;
    assert!(!status.is_closed && status.verdict.is_some());
    assert_eq!(status.changes, 2);

    let history: Vec<CaseHistory> = sent(&desk.case_history).await;
    let changes: Vec<CaseChange> = history.iter().map(|change| change.change).collect();
    let expected = [VerdictRecorded, Closed, VerdictRecorded, Reopened];
    assert_eq!(changes, expected);
    assert_eq!(history[1].actor.as_str(), "a person");
    assert_eq!(history[1].verdict_label, Some(VerdictLabel::FalsePositive));
    assert_eq!(history[3].signal_ids, [sha256(&3_u64.to_le_bytes())]);
}

#[tokio::test]
async fn a_verdict_about_an_older_state_is_kept_and_closes_nothing() {
    let desk = Desk::new();
    let statuses = desk.statuses(&calm());
    statuses.note_signals(&request([1])).await.unwrap();
    let old = desk.verdict(1);
    statuses.note_signals(&request([2])).await.unwrap();
    statuses.judge(&old).await.unwrap();
    let status = desk.status().await;
    assert!(!status.is_closed);
    assert_eq!(status.verdict.as_ref(), Some(&old));
    assert_eq!(desk.changes().await, [CaseChange::VerdictRecorded]);

    let new = desk.verdict(2);
    statuses.judge(&new).await.unwrap();
    // The queue can deliver an old one again.
    statuses.judge(&old).await.unwrap();
    let status = desk.status().await;
    assert!(status.is_closed);
    assert_eq!(status.verdict, Some(new));
}

/// A repeated request could be about any of them, so it opens the case.
#[tokio::test]
async fn a_case_with_too_many_signals_to_list_is_closed_only_for_a_moment() {
    let desk = Desk::new();
    let statuses = desk.statuses(&calm());
    for first in (0..4_500).step_by(500) {
        let many = request(first..first + 500);
        statuses.note_signals(&many).await.unwrap();
    }
    statuses.judge(&desk.verdict(9)).await.unwrap();
    assert!(desk.status().await.is_closed);
    statuses.note_signals(&request([1])).await.unwrap();
    assert!(desk.status().await.is_closed);
    statuses.note_signals(&request([4_400])).await.unwrap();
    assert!(!desk.status().await.is_closed);
}

#[tokio::test]
async fn a_verdict_that_nobody_can_read_goes_to_a_person() {
    let desk = Desk::new();
    desk.verdicts.send("{}").await.unwrap();
    let recorder = VerdictRecorder(desk.statuses(&calm()));
    desk.verdicts.deliver(&recorder, 10).await.unwrap();
    assert_eq!(desk.verdicts.dead_letters().len(), 1);
}

/// Requests and verdicts come at once, repeated and in any order, and any call can fail or crash.
#[tokio::test]
async fn whoever_closed_a_case_saw_all_its_signals() {
    let mut closed = 0;
    for seed in 0..150 {
        closed += u32::from(run(seed).await);
    }
    assert!((20..130).contains(&closed), "{closed} of 150 were closed");
}

async fn run(seed: u64) -> bool {
    let mut random = fastrand::Rng::with_seed(seed);
    let desk = Desk::new();
    let mut named: BTreeSet<Sha256> = BTreeSet::new();
    let mut requests: Vec<CaseRequest> = Vec::new();
    let mut verdicts: Vec<Verdict> = Vec::new();
    let mut shown: BTreeMap<u64, BTreeSet<Sha256>> = BTreeMap::new();
    for _ in 0..random.u32(5..15) {
        if random.u32(0..3) > 0 || requests.is_empty() {
            let request = request([random.u64(0..6), random.u64(0..6)]);
            named.extend(request.signal_ids.iter().cloned());
            requests.push(request);
        } else {
            let status = desk.status().await;
            let seen = status.signal_ids().iter().cloned().collect();
            shown.insert(status.changes, seen);
            verdicts.push(desk.verdict(status.changes));
        }
        let chaos: [Arc<Chaos>; 2] =
            std::array::from_fn(|_| Arc::new(Chaos::new(random.u64(..), 12, Coverage::default())));
        let request = random.choice(&requests).unwrap();
        let verdict = random.choice(&verdicts);
        let [requesting, judging] = [&chaos[0], &chaos[1]].map(|chaos| desk.statuses(chaos));
        let note = async {
            tokio::select! {
                () = chaos[0].crashed() => {}
                _ = requesting.note_signals(request) => {}
            }
        };
        let judge = async {
            let Some(verdict) = verdict else { return };
            tokio::select! {
                () = chaos[1].crashed() => {}
                _ = judging.judge(verdict) => {}
            }
        };
        tokio::join!(note, judge);
    }
    // The queue delivers each message until it is finished.
    let calm = desk.statuses(&calm());
    random.shuffle(&mut requests);
    random.shuffle(&mut verdicts);
    let verdicts_first = random.bool();
    if verdicts_first {
        for verdict in &verdicts {
            calm.judge(verdict).await.unwrap();
        }
    }
    for request in &requests {
        calm.note_signals(request).await.unwrap();
    }
    if !verdicts_first {
        for verdict in &verdicts {
            calm.judge(verdict).await.unwrap();
        }
    }
    let status = desk.status().await;
    let last = desk.changes().await;
    let last = last
        .iter()
        .rfind(|change| [CaseChange::Closed, CaseChange::Reopened].contains(change));
    if status.is_closed {
        assert_eq!(shown[&status.changes], named, "seed {seed}");
        assert_eq!(last, Some(&CaseChange::Closed), "seed {seed}");
    } else {
        assert_ne!(last, Some(&CaseChange::Closed), "seed {seed}");
    }
    let newest = verdicts
        .iter()
        .max_by(|a, b| a.decided_at.cmp(&b.decided_at));
    assert_eq!(status.verdict.as_ref(), newest, "seed {seed}");
    status.is_closed
}

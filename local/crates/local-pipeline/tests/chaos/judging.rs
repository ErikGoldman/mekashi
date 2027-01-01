//! People who judge cases while everything else goes on, and what must be true of a closed case.

use std::collections::BTreeSet;
use std::sync::Arc;

use console::{Judgment, give_verdict};
use fastrand::Rng;
use score::{ScoreReader, case_status};
use siem_contracts::interfaces::{Clock, Kv, Queue};
use siem_contracts::table_parts::TablePart;
use siem_contracts::testing::ManualClock;
use siem_contracts::{Id, Sha256, TableName, VerdictLabel};

use crate::World;
use crate::journal::{Journal, SeenCase};

/// Looks at a case and closes it. Nobody tries again if it fails, because the page would show the error.
pub struct Judge {
    pub kv: Arc<dyn Kv>,
    pub verdicts: Arc<dyn Queue>,
    pub clock: Arc<ManualClock>,
}

impl Judge {
    pub async fn close_a_case(&self, journal: &Journal) {
        let now = self.clock.now().unix_ms().unwrap();
        let mut random = Rng::with_seed(now.unsigned_abs());
        let cases = Vec::from_iter(journal.investigations.requested_cases());
        let Some(case_id) = random.choice(&cases) else {
            return;
        };
        let case_id: Id = case_id.parse().unwrap();
        let Ok(Some(status)) = case_status(&*self.kv, &case_id).await else {
            return;
        };
        journal.seen_cases.seen(SeenCase {
            case_id: case_id.clone(),
            signal_ids: status.signal_ids().iter().cloned().collect(),
        });
        let judgment = Judgment {
            label: VerdictLabel::Undetermined,
            note: String::new(),
            changes_seen: status.changes,
        };
        let (kv, verdicts) = (&*self.kv, &*self.verdicts);
        let user = "a person".parse().unwrap();
        let _ = give_verdict(kv, verdicts, &*self.clock, user, case_id, judgment).await;
    }
}

/// A case is closed only if somebody saw every signal that Scoring ever named for it.
pub async fn check_verdicts(world: &World) {
    let history = world
        .tables
        .rows(TablePart::first_of(TableName::CaseHistory));
    let seen = world.journal.seen_cases.all();
    for case_id in world.journal.investigations.requested_cases() {
        let id: Id = case_id.parse().unwrap();
        let status = case_status(&*world.kv, &id).await.unwrap().unwrap();
        let named: BTreeSet<Sha256> = world.journal.investigations.signals_of(&case_id);
        assert_eq!(BTreeSet::from_iter(status.signal_ids().to_vec()), named);
        let own = |change: &str| {
            let rows = history.iter().filter(|row| row["case_id"] == *case_id);
            rows.filter(|row| row["change"] == change).count()
        };
        // Each is stored once, and they take turns.
        let is_closed = own("closed") - own("reopened") == 1;
        assert_eq!(status.is_closed, is_closed, "{case_id}");
        if is_closed {
            let is_it = |seen: &SeenCase| seen.case_id == id && seen.signal_ids == named;
            assert!(seen.iter().any(is_it), "nobody saw all of {case_id}");
        }
    }
}

/// A case that a person closed needs no report, and neither does one that is part of another one.
pub async fn needs_report(world: &World, case_id: &Id) -> bool {
    let root = ScoreReader(&*world.kv).root(case_id).await.unwrap();
    let status = case_status(&*world.kv, case_id).await.unwrap();
    root == *case_id && status.is_none_or(|status| status.verdict.is_none())
}

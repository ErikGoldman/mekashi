use std::collections::BTreeSet;

use siem_contracts::interfaces::Kv;
use siem_contracts::waiting_list::{Waiting, WaitingList};
use siem_contracts::{CaseRequest, Id, Result, Sha256};

/// A question to a model shows no more, and neither does the first query.
const MAX_SIGNALS: usize = 200;
const MAX_ENTITIES: usize = 50;

/// The waiting list.
pub const WAITING_CASES: &str = "waiting_case";

pub(crate) type WaitingCase = Waiting<CaseRequest>;

pub(crate) fn waiting_cases(kv: &dyn Kv) -> WaitingList<'_> {
    WaitingList {
        kv,
        partition: WAITING_CASES,
    }
}

/// The cases that wait for an investigation, or are investigated now.
pub async fn waiting_case_ids(kv: &dyn Kv) -> Result<BTreeSet<Id>> {
    let mut ids = BTreeSet::new();
    let mut page = None;
    loop {
        let found = waiting_cases(kv)
            .waiting::<CaseRequest>(page.as_deref())
            .await?;
        ids.extend(found.waiting.into_iter().map(|case| case.about.case_id));
        page = found.next_page;
        if page.is_none() {
            return Ok(ids);
        }
    }
}

/// Scoring asks once for each group of a case, and an investigation needs all of them. The newest come first.
pub(crate) fn merge(before: Option<CaseRequest>, newest: &CaseRequest) -> CaseRequest {
    let mut merged = newest.clone();
    let Some(before) = before else {
        return merged;
    };
    merged.score = merged.score.max(before.score);
    merged.priority = merged.priority.max(before.priority);
    for entity in before.entities {
        if !merged.entities.contains(&entity) {
            merged.entities.push(entity);
        }
    }
    merged.entities.truncate(MAX_ENTITIES);
    let mut seen = BTreeSet::new();
    let all = merged.signal_ids.iter().chain(before.signal_ids.iter());
    let mut signal_ids: Vec<Sha256> = all.filter(|id| seen.insert(*id)).cloned().collect();
    signal_ids.truncate(MAX_SIGNALS);
    merged.signal_ids = signal_ids
        .try_into()
        .expect("the newest request names a signal");
    merged
}

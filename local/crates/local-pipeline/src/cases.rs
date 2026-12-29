use std::collections::{BTreeMap, BTreeSet, HashSet};

use score::ScoreReader;
use serde::Serialize;
use siem_contracts::interfaces::Kv;
use siem_contracts::{
    CaseChange, CaseHistory, CaseRequest, Entity, GroupReview, Id, Result, Sha256, Timestamp,
};
use storage::Append;

/// A case with all cases that were merged into it.
#[derive(Serialize)]
pub struct CaseView {
    pub case_id: Id,
    pub score: u64,
    pub signal_ids: BTreeSet<Sha256>,
    pub merged_case_ids: BTreeSet<Id>,
    /// The entities of its groups, with the newest facts about each.
    pub groups: Vec<GroupView>,
    /// Newest first.
    pub history: Vec<CaseHistory>,
    pub changed_at: Option<Timestamp>,
}

#[derive(Serialize)]
pub struct GroupView {
    pub entity: Entity,
    pub score: u64,
    pub reason: String,
}

/// Both lists have the newest first, and so has the answer.
pub async fn cases(
    kv: &dyn Kv,
    requests: Vec<CaseRequest>,
    history: Vec<CaseHistory>,
) -> Result<Vec<CaseView>> {
    let mut cases: BTreeMap<Id, CaseView> = BTreeMap::new();
    for request in requests {
        let case = case_of(kv, &mut cases, &request.case_id).await?;
        for entity in request.entities {
            if case.groups.iter().all(|group| group.entity != entity) {
                let score = u64::from(request.score);
                case.score = case.score.max(score);
                case.groups.push(GroupView {
                    entity,
                    score,
                    reason: request.reason.to_string(),
                });
            }
        }
    }
    let mut seen = HashSet::new();
    for change in history {
        if !seen.insert(change.key()) {
            continue;
        }
        let case = case_of(kv, &mut cases, &change.case_id).await?;
        case.signal_ids.extend(change.signal_ids.iter().cloned());
        if change.change == CaseChange::Merged {
            case.merged_case_ids.insert(change.case_id.clone());
        }
        if case.changed_at.is_none() {
            case.changed_at = Some(change.changed_at.clone());
        }
        case.history.push(change);
    }
    let mut cases: Vec<CaseView> = cases.into_values().collect();
    cases.sort_by(|a, b| b.changed_at.cmp(&a.changed_at));
    Ok(cases)
}

async fn case_of<'a>(
    kv: &dyn Kv,
    cases: &'a mut BTreeMap<Id, CaseView>,
    case_id: &Id,
) -> Result<&'a mut CaseView> {
    let root = ScoreReader(kv).root(case_id).await?;
    Ok(cases.entry(root.clone()).or_insert_with(|| CaseView {
        case_id: root,
        score: 0,
        signal_ids: BTreeSet::new(),
        merged_case_ids: BTreeSet::new(),
        groups: Vec::new(),
        history: Vec::new(),
        changed_at: None,
    }))
}

/// The newest review of each group that has no case. The list has the newest first, and so has the answer.
pub async fn groups_without_case(
    kv: &dyn Kv,
    reviews: Vec<GroupReview>,
) -> Result<Vec<GroupReview>> {
    let mut seen = HashSet::new();
    let mut groups = Vec::new();
    for review in reviews {
        let (entity_type, value) = (&review.entity_type, &review.entity_value);
        let start = &review.window_start;
        if !seen.insert((entity_type.to_string(), value.to_string(), start.clone())) {
            continue;
        }
        let status = ScoreReader(kv).group(entity_type, value, start).await?;
        if status.case_id.is_none() {
            groups.push(review);
        }
    }
    Ok(groups)
}

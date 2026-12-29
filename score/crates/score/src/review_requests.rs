use serde::{Deserialize, Serialize};
use siem_contracts::interfaces::Kv;
use siem_contracts::waiting_list::{Waiting, WaitingList};
use siem_contracts::{Result, TraceId};

use crate::group::GroupId;

/// A group that waits for a review by a model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ReviewRequest {
    pub group: GroupId,
    /// Of the signal that changed the group last.
    pub trace_id: TraceId,
}

pub(crate) type WaitingGroup = Waiting<ReviewRequest>;

pub(crate) fn review_requests(kv: &dyn Kv) -> WaitingList<'_> {
    WaitingList {
        kv,
        partition: "review_request",
    }
}

/// Call it after the group has changed.
pub(crate) async fn ask_for_review(kv: &dyn Kv, group: &GroupId, trace_id: &TraceId) -> Result<()> {
    let request = ReviewRequest {
        group: group.clone(),
        trace_id: trace_id.clone(),
    };
    let digest = group.digest();
    let list = review_requests(kv);
    list.ask(&digest, 0, |_| request.clone()).await
}

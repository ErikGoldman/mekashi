use siem_contracts::decisions::SeverityCounts;
use siem_contracts::interfaces::Kv;
use siem_contracts::{EntityType, ErrorKind, Id, InterfaceError, NonEmptyText, Result, Timestamp};

use crate::case::CaseNumber;
use crate::group::GroupId;
use crate::group_store::GroupStore;

/// Lets other parts read what Scoring knows about its groups and cases.
pub struct ScoreReader<'a>(pub &'a dyn Kv);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupStatus {
    pub counts: SeverityCounts,
    /// The case that the group's own case was merged into, or its own.
    pub case_id: Option<Id>,
}

impl ScoreReader<'_> {
    /// A group that does not exist has no signals.
    pub async fn group(
        &self,
        entity_type: &EntityType,
        entity_value: &NonEmptyText,
        window_start: &Timestamp,
    ) -> Result<GroupStatus> {
        let group = GroupId {
            entity_type: entity_type.clone(),
            entity_value: entity_value.clone(),
            window_start: window_start.clone(),
        };
        let live = GroupStore(self.0).look(&group).await?.live;
        let case_id = match live.case {
            Some(case) => Some(self.root_of(case.number).await?.id()),
            None => None,
        };
        Ok(GroupStatus {
            counts: live.counts,
            case_id,
        })
    }

    /// The case that this one was merged into, maybe over several others. Itself if it was not merged.
    pub async fn root(&self, case_id: &Id) -> Result<Id> {
        let number = CaseNumber::try_from(case_id.to_string())
            .map_err(|error| InterfaceError::new(ErrorKind::NotFound, error.to_string()))?;
        Ok(self.root_of(number).await?.id())
    }

    /// It ends, because a case is only merged into an older one.
    async fn root_of(&self, case: CaseNumber) -> Result<CaseNumber> {
        let mut root = case;
        while let Some(parent) = GroupStore(self.0).parent(root).await? {
            root = parent;
        }
        Ok(root)
    }
}

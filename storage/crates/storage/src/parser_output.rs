use serde::{Deserialize, Serialize};
use siem_contracts::decisions::ParserVersion;
use siem_contracts::{Id, ParsedBatch};

use crate::CommittedFiles;
use crate::commit_log::{Changes, Item, NewestState};

/// Which parser made the rows of a raw object that are in the table.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct ActiveVersion {
    pub raw_object_id: Id,
    pub parser_id: Id,
    pub promotion_seq: u64,
}

impl From<&ParsedBatch> for ActiveVersion {
    fn from(batch: &ParsedBatch) -> Self {
        Self {
            raw_object_id: batch.raw_object_id.clone(),
            parser_id: batch.parser_id.clone(),
            promotion_seq: batch.promotion_seq,
        }
    }
}

impl Item for ActiveVersion {
    fn key(&self) -> &str {
        &self.raw_object_id
    }

    fn version(&self) -> ParserVersion {
        ParserVersion {
            parser_id: self.parser_id.to_string(),
            promotion_seq: self.promotion_seq,
        }
    }
}

/// The files take the place of the rows that their raw objects have.
pub(crate) fn replace_older(
    files: Vec<CommittedFiles>,
    items: Vec<ActiveVersion>,
    table: &NewestState<'_, ActiveVersion>,
) -> Changes<ActiveVersion> {
    let has_rows = |raw_object_id: &&Id| table.find(raw_object_id).is_some();
    let raw_object_ids = items.iter().map(|item| &item.raw_object_id);
    Changes {
        files,
        rows: Vec::new(),
        replaced_raw_objects: raw_object_ids.filter(has_rows).cloned().collect(),
        items,
    }
}

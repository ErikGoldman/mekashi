use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use siem_contracts::decisions::ParserVersion;
use siem_contracts::{FinishedFile, Id, ParsedBatch, Timestamp};

use crate::commit_log::{Changes, Item, NewestState};
use crate::{CommittedFiles, StoredRows};

/// Which parser made the rows of a raw object that are in the table.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct ActiveVersion {
    pub raw_object_id: Id,
    pub parser_id: Id,
    pub promotion_seq: u64,
    /// As in [`StoredRows`]. A merge keeps the days apart, so this stays true.
    pub days: BTreeSet<Option<Timestamp>>,
}

impl ActiveVersion {
    /// `files` are those for the table.
    pub fn new(batch: &ParsedBatch, files: &[FinishedFile]) -> Self {
        Self {
            raw_object_id: batch.raw_object_id.clone(),
            parser_id: batch.parser_id.clone(),
            promotion_seq: batch.promotion_seq,
            days: files.iter().map(|file| file.day.clone()).collect(),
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
    let known = items
        .iter()
        .filter_map(|item| table.find(&item.raw_object_id));
    let replaced = known.map(|known| StoredRows {
        raw_object_id: known.item.raw_object_id.clone(),
        days: known.item.days.clone(),
    });
    Changes {
        files,
        rows: Vec::new(),
        // An older parser can have made no rows, and then there is nothing to look for.
        replaced: replaced.filter(|rows| !rows.days.is_empty()).collect(),
        items,
    }
}

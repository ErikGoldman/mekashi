use std::collections::HashMap;

use futures::future::try_join_all;
use siem_contracts::interfaces::Message;
use siem_contracts::{BatchCommitted, ErrorKind, Event, FinishedFile, InterfaceError};

use crate::group_counter::{GroupCounter, GroupPlace, ReadGroup};
use crate::{Detector, Rule};

#[derive(Debug, thiserror::Error)]
pub(crate) enum LookError {
    #[error("the message does not name committed events: {0}")]
    NotCommitted(#[source] serde_json::Error),
    #[error("the program asked for a message that does not exist")]
    NoMessage,
    #[error(transparent)]
    Interface(#[from] InterfaceError),
}

/// What a message is about.
pub(crate) struct Named {
    pub committed: BatchCommitted,
    /// Of the raw object that the message names.
    pub events: Vec<Event>,
}

/// The events take more than a hundred times as much memory as these files.
const MOST_BYTES_AT_ONCE: u64 = 8 * 1024 * 1024;

/// What one batch reads. Messages that follow each other share the groups, so that each is counted once, as long as their
/// files fit into memory together. If a read fails, the next message tries it again.
///
/// It reads only the files that the messages name, never the table, so it does not get slower when there are more events.
/// The proof in `core/detection_seam` needs this order: the files, then the rules, then the groups.
pub(crate) struct Look<'a> {
    detector: &'a Detector,
    messages: &'a [Message],
    /// By path, those of some messages.
    files: HashMap<String, Vec<Event>>,
    /// Of these files.
    groups: Option<Groups>,
}

pub(crate) struct Groups {
    pub rules: Vec<Rule>,
    /// Only those that can have a match that nobody knows yet.
    pub read: HashMap<GroupPlace, ReadGroup>,
}

impl<'a> Look<'a> {
    pub fn new(detector: &'a Detector, messages: &'a [Message]) -> Self {
        Self {
            detector,
            messages,
            files: HashMap::new(),
            groups: None,
        }
    }

    /// In the order of the messages.
    pub async fn named(&mut self, index: usize) -> Result<Named, LookError> {
        let message = self.messages.get(index).ok_or(LookError::NoMessage)?;
        let committed = read_committed(message)?;
        let has_all = |files: &[FinishedFile]| {
            let mut paths = files.iter().map(|file| file.path.as_str());
            paths.all(|path| self.files.contains_key(path))
        };
        if !has_all(&committed.event_files) {
            self.groups = None;
            self.files = self.read_files(&self.messages[index..]).await?;
        }
        let events = committed.event_files.iter();
        let events = events.flat_map(|file| &self.files[file.path.as_str()]);
        Ok(Named {
            events: events.cloned().collect(),
            committed,
        })
    }

    /// Those of the first message, and of as many after it as fit.
    async fn read_files(
        &self,
        messages: &[Message],
    ) -> Result<HashMap<String, Vec<Event>>, InterfaceError> {
        let mut bytes = 0;
        let committed = messages.iter().flat_map(read_committed).enumerate();
        let fitting = committed.take_while(|(place, it)| {
            bytes += it.event_files.iter().map(|file| file.bytes).sum::<u64>();
            *place == 0 || bytes <= MOST_BYTES_AT_ONCE
        });
        let files: Vec<_> = fitting.flat_map(|(_, it)| it.event_files).collect();
        let events = try_join_all(files.iter().map(|file| self.read_file(file))).await?;
        let paths = files.iter().map(|file| file.path.to_string());
        Ok(paths.zip(events).collect())
    }

    async fn read_file(&self, file: &FinishedFile) -> Result<Vec<Event>, InterfaceError> {
        let bytes = match self.detector.table_files.get(&file.path).await {
            Err(error) if error.kind == ErrorKind::NotFound && self.was_detected(file).await? => {
                return Ok(Vec::new());
            }
            read => read?,
        };
        table_rows::read_events(bytes).map_err(|error| {
            let message = format!("{} cannot be read: {error}", file.path.as_str());
            InterfaceError::new(ErrorKind::Permanent, message)
        })
    }

    /// Then the message came again long after everybody knew what is in the file.
    async fn was_detected(&self, file: &FinishedFile) -> Result<bool, InterfaceError> {
        let noted = self
            .detector
            .detected
            .are_noted(std::slice::from_ref(&file.path))
            .await?;
        Ok(noted == [true])
    }

    /// Only after `named`.
    pub async fn groups(&mut self) -> Result<&Groups, InterfaceError> {
        let groups = match self.groups.take() {
            Some(groups) => groups,
            None => self.count_new_events().await?,
        };
        Ok(self.groups.insert(groups))
    }

    async fn count_new_events(&self) -> Result<Groups, InterfaceError> {
        let rules = self.detector.rules.active().await?;
        let new = self.files.values().flatten();
        let new: Vec<&Event> = new.collect();
        Ok(Groups {
            read: GroupCounter(self.detector)
                .read_groups(&rules, &new)
                .await?,
            rules: rules.into_iter().map(|active| active.rule).collect(),
        })
    }
}

pub(crate) fn read_committed(message: &Message) -> Result<BatchCommitted, LookError> {
    serde_json::from_str(&message.body).map_err(LookError::NotCommitted)
}

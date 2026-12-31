use std::collections::{BTreeMap, HashMap};

use siem_contracts::interfaces::Message;
use siem_contracts::{BatchCommitted, Event, Id, InterfaceError, SourceId, TimeWindow, TraceId};

use crate::event_filter::EventFilter;
use crate::fields::Fields;
use crate::{Detector, Rule, StoredEvents, StoredObject};

#[derive(Debug, thiserror::Error)]
pub(crate) enum LookError {
    #[error("the message does not name committed events: {0}")]
    NotCommitted(#[source] serde_json::Error),
    #[error(transparent)]
    Interface(#[from] InterfaceError),
}

/// What a message is about.
pub(crate) struct Named {
    pub committed: BatchCommitted,
    /// Of the raw object that the message names.
    pub events: Vec<Event>,
}

/// What one batch reads. Its messages share all reads, because each query takes a while to start, and many raw objects
/// have events of the same hour. If a read fails, the next message tries it again.
///
/// The proof in `core/detection_seam` needs this order: the raw objects of all messages, then the rules, then the
/// windows. A window that was read before a raw object could lack its events.
pub(crate) struct Look<'a> {
    detector: &'a Detector,
    messages: &'a [Message],
    /// Of the raw objects of all messages.
    events: Option<HashMap<Id, Vec<Event>>>,
    windows: Option<Windows<'a>>,
}

impl<'a> Look<'a> {
    pub fn new(detector: &'a Detector, messages: &'a [Message]) -> Self {
        Self {
            detector,
            messages,
            events: None,
            windows: None,
        }
    }

    pub async fn named(&mut self, message: &Message) -> Result<Named, LookError> {
        let committed = read_committed(message)?;
        let events = self.events_of_all(&committed.trace_id).await?;
        let events = events.get(&committed.raw_object_id).cloned();
        Ok(Named {
            committed,
            events: events.unwrap_or_default(),
        })
    }

    async fn events_of_all(
        &mut self,
        trace_id: &TraceId,
    ) -> Result<&HashMap<Id, Vec<Event>>, InterfaceError> {
        let events = match self.events.take() {
            Some(events) => events,
            None => {
                let committed = self.messages.iter().flat_map(read_committed);
                // Without a time there are no events.
                let stored = committed.filter_map(|it| {
                    Some(StoredObject {
                        raw_object_id: it.raw_object_id,
                        event_times: it.event_times?,
                    })
                });
                let stored: Vec<_> = stored.collect();
                self.detector
                    .events
                    .of_raw_objects(&stored, trace_id)
                    .await?
            }
        };
        Ok(self.events.insert(events))
    }

    /// Only after `named`.
    pub async fn windows(&mut self) -> Result<&mut Windows<'a>, InterfaceError> {
        let windows = match self.windows.take() {
            Some(windows) => windows,
            None => Windows {
                rules: self.detector.rules.active().await?,
                stored: &*self.detector.events,
                read: BTreeMap::new(),
            },
        };
        Ok(self.windows.insert(windows))
    }
}

fn read_committed(message: &Message) -> Result<BatchCommitted, LookError> {
    serde_json::from_str(&message.body).map_err(LookError::NotCommitted)
}

pub(crate) struct Windows<'a> {
    pub rules: Vec<Rule>,
    stored: &'a dyn StoredEvents,
    read: BTreeMap<(SourceId, TimeWindow), Vec<Event>>,
}

impl Windows<'_> {
    /// The events that a rule can use. The others are left out, because a batch can keep many windows in memory.
    pub async fn events_in(
        &mut self,
        source_id: &SourceId,
        window: &TimeWindow,
        trace_id: &TraceId,
    ) -> Result<&[Event], InterfaceError> {
        let key = (source_id.clone(), window.clone());
        if !self.read.contains_key(&key) {
            let rules = self.rules.iter();
            let filter = EventFilter::for_rules(rules.filter(|rule| rule.source_id == *source_id));
            let stored = self.stored;
            let mut events = stored
                .in_window(source_id, window, &filter, trace_id)
                .await?;
            events.retain(|event| {
                let fields = Fields::of(event);
                self.rules
                    .iter()
                    .any(|rule| rule.role_of(&fields).is_some())
            });
            self.read.insert(key.clone(), events);
        }
        Ok(&self.read[&key])
    }
}

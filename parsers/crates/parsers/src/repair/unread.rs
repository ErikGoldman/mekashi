use std::cmp::Ordering;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use siem_contracts::decisions::SourceCondition;
use siem_contracts::interfaces::Kv;
use siem_contracts::raw_object::RawRecord;
use siem_contracts::waiting_list::{Waiting, WaitingList};
use siem_contracts::{
    EnvelopeHeader, NonEmptyText, ParseFailure, ParserTest, Result, Sha256, SourceId, TraceId,
};

use crate::promotion::sample;

/// The rest is noted once a newer parser is there and still fails.
const MAX_CAUSES: usize = 5;
const MAX_SAMPLES: usize = 2;
/// A question to a model shows all of a sample, and the whole note has to fit into one KV record.
pub(crate) const MAX_SAMPLE_BYTES: usize = 16_000;

/// What parsers of one source could not read. It is noted before the failures are handed on, and stays until a newer
/// parser gets the raw files again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnreadLogs {
    pub source_id: SourceId,
    pub trace_id: TraceId,
    /// The raw files that parsers from this version on could not read are not read again yet.
    pub oldest_seq: u64,
    /// The newest parser that could not read something. 0 if there was no parser.
    pub newest_seq: u64,
    /// Why the newest one could not.
    pub causes: Vec<Cause>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cause {
    pub fingerprint: Sha256,
    pub error: NonEmptyText,
    /// Tests that expect nothing yet. None if all such records are too large.
    pub samples: Vec<ParserTest>,
    /// Why no model could help. None while one may still try.
    pub given_up: Option<String>,
}

/// The waiting list.
pub const UNREAD_LOGS: &str = "unread_logs";

pub(crate) type WaitingSource = Waiting<UnreadLogs>;

pub(crate) fn unread_logs(kv: &dyn Kv) -> WaitingList<'_> {
    WaitingList {
        kv,
        partition: UNREAD_LOGS,
    }
}

/// None if every log of the source is read, or is about to be.
pub async fn unread_logs_of(kv: &dyn Kv, source_id: &SourceId) -> Result<Option<UnreadLogs>> {
    let found = unread_logs(kv).find(source_id.as_str()).await?;
    Ok(found.map(|waiting: WaitingSource| waiting.about))
}

impl Cause {
    fn add_samples(&mut self, new: Vec<ParserTest>) {
        for sample in new {
            if self.samples.len() < MAX_SAMPLES && !self.samples.contains(&sample) {
                self.samples.push(sample);
            }
        }
    }
}

/// Causes of the failures in one raw file.
#[derive(Default)]
pub(crate) struct Causes(BTreeMap<Sha256, Cause>);

impl Causes {
    pub fn add(&mut self, failure: &ParseFailure, header: &EnvelopeHeader, record: &RawRecord) {
        if self.0.len() == MAX_CAUSES && !self.0.contains_key(&failure.fingerprint) {
            return;
        }
        let cause = self.0.entry(failure.fingerprint.clone());
        let cause = cause.or_insert_with(|| Cause {
            fingerprint: failure.fingerprint.clone(),
            error: failure.error.clone(),
            samples: Vec::new(),
            given_up: None,
        });
        if cause.samples.len() < MAX_SAMPLES && record.body.len() <= MAX_SAMPLE_BYTES {
            let (content_type, received_at) = (&header.content_type, &header.received_at);
            cause.samples.push(sample(
                &failure.source_id,
                content_type.clone(),
                received_at.clone(),
                &record.body,
            ));
        }
    }
}

/// Writes only if something is new, because many raw files fail in the same way.
pub(crate) async fn note_unread(
    kv: &dyn Kv,
    source_id: &SourceId,
    trace_id: &TraceId,
    promotion_seq: u64,
    causes: &Causes,
) -> Result<()> {
    if causes.0.is_empty() {
        return Ok(());
    }
    let new = UnreadLogs {
        source_id: source_id.clone(),
        trace_id: trace_id.clone(),
        oldest_seq: promotion_seq,
        newest_seq: promotion_seq,
        causes: causes.0.values().cloned().collect(),
    };
    let known = unread_logs_of(kv, source_id).await?;
    if known.is_some_and(|known| known.clone().and(new.clone()) == known) {
        return Ok(());
    }
    let merge = |before: Option<UnreadLogs>| match before {
        Some(before) => before.and(new.clone()),
        None => new.clone(),
    };
    // Any time will do, because only a claim makes others wait.
    unread_logs(kv).ask(source_id.as_str(), 0, merge).await
}

impl UnreadLogs {
    fn and(mut self, new: Self) -> Self {
        self.oldest_seq = self.oldest_seq.min(new.oldest_seq);
        match self.newest_seq.cmp(&new.newest_seq) {
            Ordering::Greater => {}
            Ordering::Less => {
                self.newest_seq = new.newest_seq;
                self.causes = new.causes;
            }
            Ordering::Equal => new.causes.into_iter().for_each(|cause| self.add(cause)),
        }
        self
    }

    fn add(&mut self, new: Cause) {
        let is_same = |known: &Cause| known.fingerprint == new.fingerprint;
        match self.causes.iter().position(is_same) {
            Some(known) => self.causes[known].add_samples(new.samples),
            None if self.causes.len() < MAX_CAUSES => self.causes.push(new),
            None => {}
        }
    }

    /// What is left once a parser of this version gets all raw files again that older ones could not read.
    pub(crate) fn after_replay_with(mut self, promotion_seq: u64) -> Option<Self> {
        self.oldest_seq = self.oldest_seq.max(promotion_seq);
        (self.newest_seq >= promotion_seq).then_some(self)
    }

    pub(crate) fn given_up_on(mut self, fingerprint: &Sha256, reason: &str) -> Self {
        for cause in &mut self.causes {
            if cause.fingerprint == *fingerprint {
                cause.given_up = Some(reason.to_owned());
            }
        }
        self
    }

    /// `active_seq` is 0 if the source has no parser.
    pub fn condition(&self, active_seq: u64) -> SourceCondition {
        if active_seq > self.oldest_seq {
            SourceCondition::Outdated
        } else if active_seq > 0 && self.next_cause().is_some() {
            SourceCondition::Broken
        } else {
            SourceCondition::Hopeless
        }
    }

    /// A repair is about one cause, so that a log that nobody can read does not stop the others.
    pub(crate) fn next_cause(&self) -> Option<&Cause> {
        self.causes.iter().find(|cause| cause.given_up.is_none())
    }
}

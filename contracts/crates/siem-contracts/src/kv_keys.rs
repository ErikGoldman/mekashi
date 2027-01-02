//! Where shared records live in the KV store, so that every stage finds what another wrote.

use std::num::NonZeroU64;

use crate::identity::sha256;
use crate::interfaces::KvKey;
use crate::progress::Step;
use crate::table_parts::TablePart;
use crate::{
    BlobPath, BudgetScope, Entity, EntityType, EntityTypeScope, Id, ModelTask, NonEmptyText,
    Sha256, SourceId, SourceScope, Timestamp, TraceId,
};

const LONGEST_READABLE_TEXT: usize = 500;
const DIGEST: &str = "sha256:";

/// Text that somebody else chose, such as a name in a log, for use in a key. Without this a very long name would
/// be refused by the KV store, and whoever writes the log could stop the work on it.
pub fn text_in_key(text: &str) -> String {
    if text.len() <= LONGEST_READABLE_TEXT && !text.starts_with(DIGEST) {
        return text.to_owned();
    }
    format!("{DIGEST}{}", sha256(text.as_bytes()).as_str())
}

/// Holds every [`Source`](crate::Source), each as JSON under its ID.
pub const SOURCES: &str = "source";

pub fn source(source_id: &SourceId) -> KvKey {
    KvKey {
        partition: SOURCES.into(),
        sort: source_id.to_string(),
    }
}

/// Holds every [`ExpectedSender`](crate::ExpectedSender), each as JSON.
pub const EXPECTED_SENDERS: &str = "expected_sender";

/// Without an entity, any log of the source counts.
pub fn expected_sender(source_id: &SourceId, entity: Option<&Entity>) -> KvKey {
    of_sender(EXPECTED_SENDERS, source_id, entity)
}

/// The time at which the sender was heard last, as JSON. See [`last_arrivals`](crate::last_arrivals).
pub fn last_arrival(source_id: &SourceId, entity: Option<&Entity>) -> KvKey {
    of_sender("last_arrival", source_id, entity)
}

/// Holds how far the endpoint is with each source, each as JSON. The endpoint may write nothing else.
pub const NEWEST_RECEIVED: &str = "newest_received";

/// See [`progress`](crate::progress).
pub fn progress(source_id: &SourceId, step: Step) -> KvKey {
    let of_part = |step, part| (step, format!("{}/{}", source_id.as_str(), u64::from(part)));
    let (partition, sort) = match step {
        Step::Received => (NEWEST_RECEIVED, source_id.to_string()),
        Step::Bundled(part) => of_part("newest_bundled", part),
        Step::Detected(part) => of_part("newest_detected", part),
    };
    KvKey {
        partition: partition.into(),
        sort,
    }
}

/// See [`TestState`](crate::test_log::TestState).
pub fn test_state() -> KvKey {
    KvKey {
        partition: "test_log".into(),
        sort: "state".into(),
    }
}

/// See [`DetectedFiles`](crate::detected_files::DetectedFiles). Each has a partition of its own, because there can be thousands a
/// second.
pub fn detected_file(path: &BlobPath) -> KvKey {
    KvKey {
        partition: format!("detected_file/{}", path.as_str()),
        sort: "detected".into(),
    }
}

fn of_sender(partition: &str, source_id: &SourceId, entity: Option<&Entity>) -> KvKey {
    let source_id = source_id.as_str();
    KvKey {
        partition: partition.into(),
        sort: match entity {
            None => source_id.into(),
            Some(entity) => format!(
                "{source_id}/{}/{}",
                entity.type_.as_str(),
                text_in_key(&entity.value)
            ),
        },
    }
}

/// Holds every [`RawTtlSetting`](crate::RawTtlSetting), each as JSON.
pub const RAW_TTLS: &str = "raw_ttl";

pub fn raw_ttl(scope: &SourceScope) -> KvKey {
    scoped(RAW_TTLS, scope)
}

/// Holds every [`BudgetSetting`](crate::BudgetSetting), each as JSON.
pub const BUDGETS: &str = "budget";

pub fn budget(scope: &BudgetScope) -> KvKey {
    KvKey {
        partition: BUDGETS.into(),
        sort: match scope {
            BudgetScope::Total => "total".into(),
            BudgetScope::Stage { stage } => format!("stage/{stage}"),
            BudgetScope::Source { source_id } => format!("source/{}", source_id.as_str()),
        },
    }
}

/// Holds every [`AlertChannel`](crate::AlertChannel), each as JSON.
pub const ALERT_CHANNELS: &str = "alert_channel";

pub fn alert_channel(channel_id: &Id) -> KvKey {
    KvKey {
        partition: ALERT_CHANNELS.into(),
        sort: channel_id.to_string(),
    }
}

/// Holds every [`RegisteredModel`](crate::RegisteredModel), each as JSON.
pub const MODELS: &str = "model";

pub fn model(name: &NonEmptyText) -> KvKey {
    KvKey {
        partition: MODELS.into(),
        sort: name.to_string(),
    }
}

/// Holds every [`TaskAssignment`](crate::TaskAssignment), each as JSON.
pub const TASK_ASSIGNMENTS: &str = "task_assignment";

pub fn task_assignment(task: ModelTask) -> KvKey {
    KvKey {
        partition: TASK_ASSIGNMENTS.into(),
        sort: task.to_string(),
    }
}

/// Holds every [`GroupFieldsSetting`](crate::GroupFieldsSetting), each as JSON.
pub const GROUP_FIELDS: &str = "group_fields";

pub fn group_fields(scope: &SourceScope) -> KvKey {
    scoped(GROUP_FIELDS, scope)
}

/// The only [`IndexTypesSetting`](crate::IndexTypesSetting), as JSON.
pub fn index_types() -> KvKey {
    KvKey {
        partition: "index_types".into(),
        sort: "all".into(),
    }
}

/// Holds every [`IndexFieldsSetting`](crate::IndexFieldsSetting), each as JSON.
pub const INDEX_FIELDS: &str = "index_fields";

pub fn index_fields(scope: &SourceScope) -> KvKey {
    scoped(INDEX_FIELDS, scope)
}

/// Holds the [`SpendingLimitSetting`](crate::SpendingLimitSetting) as JSON.
pub const SPENDING_LIMITS: &str = "spending_limit";

/// There is one for everything together.
pub fn spending_limit() -> KvKey {
    KvKey {
        partition: SPENDING_LIMITS.into(),
        sort: "total".into(),
    }
}

/// Holds every [`EventTimesSetting`](crate::EventTimesSetting), each as JSON.
pub const EVENT_TIMES: &str = "event_times";

pub fn event_times(scope: &SourceScope) -> KvKey {
    scoped(EVENT_TIMES, scope)
}

/// Holds every [`GroupingSetting`](crate::GroupingSetting), each as JSON.
pub const GROUPINGS: &str = "grouping";

pub fn grouping(scope: &EntityTypeScope) -> KvKey {
    KvKey {
        partition: GROUPINGS.into(),
        sort: match scope {
            EntityTypeScope::Global => "global".into(),
            EntityTypeScope::EntityType(entity_type) => {
                format!("entity_type/{}", entity_type.as_str())
            }
        },
    }
}

/// Holds every [`CommonEntity`](crate::CommonEntity), each as JSON.
pub const COMMON_ENTITIES: &str = "common_entity";

pub fn common_entity(entity_type: &EntityType, value: &str) -> KvKey {
    KvKey {
        partition: COMMON_ENTITIES.into(),
        sort: format!("{}/{}", entity_type.as_str(), text_in_key(value)),
    }
}

/// Holds every [`SettingChange`](crate::SettingChange), each as JSON, from the oldest to the newest.
pub const SETTING_CHANGES: &str = "setting_change";

/// `changed` is the key of the setting.
pub fn setting_change(changed_at: &Timestamp, trace_id: &TraceId, changed: &KvKey) -> KvKey {
    let (changed_at, trace_id) = (changed_at.as_str(), trace_id.as_str());
    let KvKey { partition, sort } = changed;
    KvKey {
        partition: SETTING_CHANGES.into(),
        sort: format!("{changed_at}/{trace_id}/{partition}/{sort}"),
    }
}

fn scoped(setting: &str, scope: &SourceScope) -> KvKey {
    KvKey {
        partition: setting.into(),
        sort: match scope {
            SourceScope::Global => "global".into(),
            SourceScope::Source(source_id) => format!("source/{}", source_id.as_str()),
        },
    }
}

/// Holds every [`ParserAcceptanceSetting`](crate::ParserAcceptanceSetting), each as JSON.
pub const PARSER_ACCEPTANCES: &str = "parser_acceptance";

pub fn parser_acceptance(scope: &SourceScope) -> KvKey {
    scoped(PARSER_ACCEPTANCES, scope)
}

/// The partition with every [`ParserProposal`](crate::ParserProposal) for a source.
pub fn parser_proposals(source_id: &SourceId) -> String {
    format!("parser_proposal/{}", source_id.as_str())
}

/// `fingerprint` is that of the failure which the proposal repairs.
pub fn parser_proposal(source_id: &SourceId, fingerprint: &Sha256) -> KvKey {
    KvKey {
        partition: parser_proposals(source_id),
        sort: fingerprint.to_string(),
    }
}

/// Holds the [`ActiveParser`](crate::ActiveParser) of each source, as JSON.
pub const ACTIVE_PARSERS: &str = "active_parser";

pub fn active_parser(source_id: &SourceId) -> KvKey {
    KvKey {
        partition: ACTIVE_PARSERS.into(),
        sort: source_id.to_string(),
    }
}

/// The partition with every [`ActiveParser`](crate::ActiveParser) that a source used before, the oldest first.
pub fn older_parsers(source_id: &SourceId) -> String {
    format!("older_parser/{}", source_id.as_str())
}

pub fn older_parser(source_id: &SourceId, promotion_seq: NonZeroU64) -> KvKey {
    KvKey {
        partition: older_parsers(source_id),
        // With all digits of the largest number, so that text order is number order.
        sort: format!("{promotion_seq:020}"),
    }
}

/// The partition with every [`ParserTest`](crate::ParserTest) of a source.
pub fn parser_tests(source_id: &SourceId) -> String {
    format!("parser_test/{}", source_id.as_str())
}

/// `digest` is that of the record in the test.
pub fn parser_test(source_id: &SourceId, digest: &Sha256) -> KvKey {
    KvKey {
        partition: parser_tests(source_id),
        sort: digest.to_string(),
    }
}

/// Says which rows with this key a table got in a commit that it does not list any more. Each has a partition of its own,
/// because a table can get many in one second.
pub fn stored_rows(table: TablePart, key: &str) -> KvKey {
    KvKey {
        partition: format!("stored_rows/{table}/{}", text_in_key(key)),
        sort: "newest".into(),
    }
}

/// Holds the only [`OpenParts`](crate::OpenParts), as JSON.
pub fn open_parts() -> KvKey {
    KvKey {
        partition: "open_parts".into(),
        sort: "all".into(),
    }
}

/// Holds a [`RawObjectStatus`](crate::RawObjectStatus) as JSON. `path` is that of the raw object.
pub fn raw_object_status(source_id: &SourceId, path: &BlobPath) -> KvKey {
    KvKey {
        partition: raw_object_statuses(source_id),
        sort: path.to_string(),
    }
}

/// The partition with the status of every raw object of a source, from the oldest day to the newest.
pub fn raw_object_statuses(source_id: &SourceId) -> String {
    format!("raw_object_status/{}", source_id.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_text_fits_into_a_key() {
        let long = "x".repeat(1_000_000);
        for text in ["root", "", &long] {
            let entity_type = EntityType::try_from("user").unwrap();
            common_entity(&entity_type, text).require_valid().unwrap();
        }
        assert_eq!(text_in_key("root"), "root");
        assert_ne!(text_in_key(&long), text_in_key(&long[1..]));
    }

    #[test]
    fn nobody_can_choose_the_key_of_a_longer_text() {
        let long = "x".repeat(LONGEST_READABLE_TEXT + 1);
        assert_ne!(text_in_key(&text_in_key(&long)), text_in_key(&long));
    }
}

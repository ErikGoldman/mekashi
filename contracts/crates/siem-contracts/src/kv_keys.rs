//! Where shared records live in the KV store, so that every stage finds what another wrote.

use std::num::NonZeroU64;

use crate::interfaces::KvKey;
use crate::{
    BlobPath, BudgetScope, Entity, EntityType, EntityTypeScope, Id, ModelTask, NonEmptyText,
    Sha256, SourceId, SourceScope,
};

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
    let source_id = source_id.as_str();
    KvKey {
        partition: EXPECTED_SENDERS.into(),
        sort: match entity {
            None => source_id.into(),
            Some(entity) => format!(
                "{source_id}/{}/{}",
                entity.type_.as_str(),
                entity.value.as_str()
            ),
        },
    }
}

/// Holds a [`RawTtlSetting`](crate::RawTtlSetting) as JSON.
pub fn raw_ttl(scope: &SourceScope) -> KvKey {
    scoped("raw_ttl", scope)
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

/// Holds a [`GroupFieldsSetting`](crate::GroupFieldsSetting) as JSON.
pub fn group_fields(scope: &SourceScope) -> KvKey {
    scoped("group_fields", scope)
}

/// Holds a [`GroupingSetting`](crate::GroupingSetting) as JSON.
pub fn grouping(scope: &EntityTypeScope) -> KvKey {
    KvKey {
        partition: "grouping".into(),
        sort: match scope {
            EntityTypeScope::Global => "global".into(),
            EntityTypeScope::EntityType(entity_type) => {
                format!("entity_type/{}", entity_type.as_str())
            }
        },
    }
}

/// Holds anything if the entity is common, such as the shared address of a gateway. A group of signals
/// about it says less about an attack.
pub fn common_entity(entity_type: &EntityType, value: &str) -> KvKey {
    KvKey {
        partition: format!("common_entity/{}", entity_type.as_str()),
        sort: value.into(),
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

/// Holds the [`ActiveParser`](crate::ActiveParser) of a source as JSON.
pub fn active_parser(source_id: &SourceId) -> KvKey {
    KvKey {
        partition: "active_parser".into(),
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

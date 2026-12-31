//! The tables that Storage writes. The numbers that Iceberg gives to the columns follow from their order here.

use iceberg_tables::ColumnKind::{ListOf, ListOfRecords, Single};
use iceberg_tables::Primitive::{Boolean, Long, String, Timestamptz};
use iceberg_tables::{Column, ColumnKind, Primitive, TableDefinition};
use siem_contracts::TableName;

pub const ALL: [TableName; 10] = [
    TableName::Events,
    TableName::ParseFailures,
    TableName::StageStats,
    TableName::Signals,
    TableName::SignalEntities,
    TableName::GroupReviews,
    TableName::CaseHistory,
    TableName::CostLog,
    TableName::ValueIndex,
    TableName::OutdatedCopies,
];

pub fn definition(table: TableName) -> TableDefinition {
    match table {
        TableName::Events => TableDefinition {
            name: "events",
            columns: with(
                required(&[
                    ("schema_version", Long),
                    ("trace_id", String),
                    ("event_id", String),
                    ("record_id", String),
                    ("position", Long),
                    ("raw_object_id", String),
                    ("source_id", String),
                    ("parser_id", String),
                    ("promotion_seq", Long),
                    ("event_time", Timestamptz),
                    ("received_at", Timestamptz),
                    ("ocsf", String),
                    ("unmapped", String),
                ]),
                [
                    Column::required("entities", entities()),
                    Column::required("indexed_values", entities()),
                ],
            ),
            day_of: Some("event_time"),
        },
        TableName::ParseFailures => TableDefinition {
            name: "parse_failures",
            columns: required(&[
                ("schema_version", Long),
                ("trace_id", String),
                ("raw_object_id", String),
                ("record_index", Long),
                ("record_id", String),
                ("source_id", String),
                ("parser_id", String),
                ("fingerprint", String),
                ("error", String),
                ("machine", String),
                ("state", String),
            ]),
            // Its rows have no time of their own.
            day_of: None,
        },
        TableName::StageStats => TableDefinition {
            name: "stage_stats",
            columns: required(&[
                ("schema_version", Long),
                ("trace_id", String),
                ("stat_id", String),
                ("stage", String),
                ("source_id", String),
                ("window_start", Timestamptz),
                ("window_end", Timestamptz),
                ("records_in", Long),
                ("records_out", Long),
                ("failures", Long),
                ("skipped", Long),
                ("bytes", Long),
            ]),
            day_of: Some("window_start"),
        },
        TableName::Signals => TableDefinition {
            name: "signals",
            columns: with(
                required(&[
                    ("schema_version", Long),
                    ("trace_id", String),
                    ("signal_id", String),
                    ("rule_id", String),
                    ("rule_version", Long),
                    ("window_start", Timestamptz),
                    ("window_end", Timestamptz),
                    ("source_id", String),
                    ("severity", String),
                    ("mandatory_alert", Boolean),
                    ("event_time", Timestamptz),
                    ("is_replay", Boolean),
                ]),
                [
                    Column::required("entities", entities()),
                    Column::required("event_ids", ListOf(String)),
                ],
            ),
            day_of: Some("event_time"),
        },
        TableName::SignalEntities => TableDefinition {
            name: "signal_entities",
            columns: required(&[
                ("schema_version", Long),
                ("trace_id", String),
                ("entity_type", String),
                ("entity_value", String),
                ("event_time", Timestamptz),
                ("signal_id", String),
                ("source_id", String),
                ("rule_id", String),
                ("severity", String),
            ]),
            day_of: Some("event_time"),
        },
        TableName::GroupReviews => TableDefinition {
            name: "group_reviews",
            columns: required(&[
                ("schema_version", Long),
                ("trace_id", String),
                ("entity_type", String),
                ("entity_value", String),
                ("window_start", Timestamptz),
                ("reviewed_at", Timestamptz),
                ("math_score", Long),
                ("model_result", String),
                ("reason", String),
            ]),
            day_of: Some("reviewed_at"),
        },
        TableName::CaseHistory => TableDefinition {
            name: "case_history",
            columns: with(
                required(&[
                    ("schema_version", Long),
                    ("trace_id", String),
                    ("case_id", String),
                    ("changed_at", Timestamptz),
                    ("change", String),
                    ("actor", String),
                ]),
                [
                    Column::required("signal_ids", ListOf(String)),
                    Column::optional("merged_into_case_id", Single(String)),
                    Column::optional("verdict_label", Single(String)),
                    Column::optional("note", Single(String)),
                ],
            ),
            day_of: Some("changed_at"),
        },
        TableName::CostLog => TableDefinition {
            name: "cost_log",
            columns: with(
                required(&[
                    ("schema_version", Long),
                    ("trace_id", String),
                    ("cost_id", String),
                    ("request_id", String),
                    ("stage", String),
                    ("spent_at", Timestamptz),
                    ("cost_microusd", Long),
                ]),
                [
                    Column::optional("source_id", Single(String)),
                    Column::optional("model_name", Single(String)),
                ],
            ),
            day_of: Some("spent_at"),
        },
        // One row for each file of events, so an index that lists a file has all of its values.
        TableName::ValueIndex => TableDefinition {
            name: "value_index",
            columns: with(
                required(&[("data_file", String), ("day", Timestamptz)]),
                [Column::required("indexed_values", entities())],
            ),
            day_of: Some("day"),
        },
        // Copies of events that a query about some days leaves out. `core/search_by_day` says which.
        TableName::OutdatedCopies => TableDefinition {
            name: "outdated_copies",
            columns: required(&[
                ("event_id", String),
                ("raw_object_id", String),
                ("promotion_seq", Long),
            ]),
            day_of: None,
        },
    }
}

fn required(columns: &[(&'static str, Primitive)]) -> Vec<Column> {
    let columns = columns.iter();
    columns
        .map(|(name, primitive)| Column::required(name, Single(*primitive)))
        .collect()
}

fn with<const N: usize>(mut columns: Vec<Column>, others: [Column; N]) -> Vec<Column> {
    columns.extend(others);
    columns
}

fn entities() -> ColumnKind {
    ListOfRecords(vec![("type", String), ("value", String)])
}

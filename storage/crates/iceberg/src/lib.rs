//! Reads and writes Iceberg tables, as far as this system needs them: tables of version 2 with one schema and at most a
//! partition by day, in which commits replace whole files.
//!
//! Three proved programs decide. `core/table_change` says whether a table may change and what its new snapshot takes
//! over, `core/row_search` which files may have the rows that a commit replaces, and `core/merge_choice` which small files
//! become one. This crate reads and writes the files around these decisions. The format is that of
//! <https://iceberg.apache.org/spec>.

mod avro;
mod catalog;
mod changed_days;
mod commit;
mod data_files;
mod day;
mod errors;
mod files;
mod finished_files;
mod leftovers;
mod manifest;
mod merge;
mod metadata;
mod opened_manifests;
mod row_search;
mod rows;
mod schema;
mod snapshot_files;
mod store;

pub use catalog::{Catalog, NewTable};
pub use changed_days::SeenManifests;
pub use commit::{Change, Replaced};
pub use day::{Day, Days};
pub use files::TableFiles;
pub use finished_files::DescribedFile;
pub use leftovers::NamedFiles;
pub use merge::{FileSwap, MergeLimits, OldFile, Swapped};
pub use metadata::Snapshot;
pub use row_search::WantedRows;
pub use rows::rows_from_json;
pub use schema::{
    Column, ColumnKind, Nested, Primitive, Schema, SchemaField, TableDefinition, Type,
};
pub use store::{PlannedFile, Table, TablePlace, TablePrograms, TableStore};

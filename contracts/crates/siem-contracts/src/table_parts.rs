//! A table can have only one commit at a time, and each can only be so large. So a table with very many rows is stored as
//! several tables, its parts, and each part has commits of its own. Readers put them together.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::interfaces::Kv;
use crate::settings::find_record;
use crate::{OpenParts, Result, SchemaVersion, TableName, Timestamp, kv_keys};

pub use crate::generated::PartNumber;

/// Where everything goes as long as there is little of it. The only one of most tables.
pub const FIRST_PART: PartNumber = PartNumber::LEAST;

/// One of the tables that together are a table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TablePart {
    pub table: TableName,
    pub part: PartNumber,
}

impl TablePart {
    /// All of a table that nobody splits.
    pub const fn first_of(table: TableName) -> Self {
        let part = FIRST_PART;
        Self { table, part }
    }

    pub fn all_of(table: TableName) -> Vec<Self> {
        let is_split = matches!(
            table,
            TableName::Events | TableName::ParseFailures | TableName::ValueIndex
        );
        match is_split {
            true => PartNumber::all().map(|part| Self { table, part }).collect(),
            false => vec![Self::first_of(table)],
        }
    }
}

impl fmt::Display for TablePart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&name_of_part(&self.table.to_string(), '_', self.part))
    }
}

/// What belongs to the first part has the plain name, such as `events`. The others are `events_1` and so on.
pub fn name_of_part(name: &str, separator: char, part: PartNumber) -> String {
    match part {
        FIRST_PART => name.to_owned(),
        part => format!("{name}{separator}{}", u64::from(part)),
    }
}

/// Something that each part has of its own, such as a queue.
#[derive(Clone, Debug, PartialEq)]
pub struct PerPart<T>(Vec<T>);

impl<T> PerPart<T> {
    pub fn new(create: impl FnMut(PartNumber) -> T) -> Self {
        Self(PartNumber::all().map(create).collect())
    }

    pub fn of(&self, part: PartNumber) -> &T {
        &self.0[position(part)]
    }

    pub fn of_mut(&mut self, part: PartNumber) -> &mut T {
        &mut self.0[position(part)]
    }

    pub fn map<'a, R>(&'a self, mut convert: impl FnMut(PartNumber, &'a T) -> R) -> PerPart<R> {
        PerPart(self.iter().map(|(part, it)| convert(part, it)).collect())
    }

    /// In the order of the parts.
    pub fn iter(&self) -> impl Iterator<Item = (PartNumber, &T)> {
        PartNumber::all().zip(&self.0)
    }
}

fn position(part: PartNumber) -> usize {
    usize::try_from(u64::from(part)).expect("there are few parts")
}

impl<T: Default> Default for PerPart<T> {
    fn default() -> Self {
        Self::new(|_| T::default())
    }
}

/// A change counts only this long after it was written.
pub const TELL_BEFORE_MS: i64 = 2 * 60 * 1000;

impl OpenParts {
    /// New raw objects went to the parts from 0 to this one at that time.
    pub fn last_at(&self, time: &Timestamp) -> PartNumber {
        let changes = self.changes.iter().rev();
        let mut before = changes.filter(|change| change.since <= *time);
        before.next().map_or(FIRST_PART, |change| change.last)
    }

    /// Also if it does not count yet.
    pub fn newest_last(&self) -> PartNumber {
        let newest = self.changes.last();
        newest.map_or(FIRST_PART, |change| change.last)
    }
}

pub async fn open_parts(kv: &dyn Kv) -> Result<OpenParts> {
    let known = find_record(kv, &kv_keys::open_parts()).await?;
    Ok(known.unwrap_or_else(only_the_first))
}

pub fn only_the_first() -> OpenParts {
    OpenParts {
        schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
        changes: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_part_has_the_name_of_the_table() {
        let names: Vec<String> = TablePart::all_of(TableName::ValueIndex)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(names.len(), PartNumber::all().count());
        assert_eq!(
            names[..3],
            ["value_index", "value_index_1", "value_index_2"]
        );
    }

    #[test]
    fn most_tables_have_one_part() {
        let parts = TablePart::all_of(TableName::Signals);
        let [only] = parts[..] else {
            panic!("there are {}", parts.len());
        };
        assert_eq!(only.to_string(), "signals");
    }

    #[test]
    fn each_part_has_its_own() {
        let names = PerPart::new(|part| name_of_part("parsed", '_', part));
        for (part, name) in names.iter() {
            assert_eq!(names.of(part), name);
        }
        assert_eq!(names.of(3.try_into().unwrap()), "parsed_3");
    }

    #[test]
    fn an_object_goes_where_it_went_when_its_logs_arrived() {
        let open: OpenParts = serde_json::from_value(serde_json::json!({
            "schema_version": 1,
            "changes": [
                { "since": "2026-01-15T10:00:00.000Z", "last": 3 },
                { "since": "2026-01-15T12:00:00.000Z", "last": 1 },
            ],
        }))
        .unwrap();
        for (time, expected) in [("09:59", 0), ("10:00", 3), ("11:59", 3), ("12:00", 1)] {
            let time = format!("2026-01-15T{time}:00.000Z").parse().unwrap();
            assert_eq!(u64::from(open.last_at(&time)), expected);
        }
        assert_eq!(u64::from(open.newest_last()), 1);
    }
}

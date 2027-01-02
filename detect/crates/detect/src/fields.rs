use std::sync::LazyLock;

use serde_json::{Map, Value};
use siem_contracts::event_fields::{everything_at, has_something_at, values_at};
use siem_contracts::{Event, FieldPath};

static NOTHING: LazyLock<Map<String, Value>> = LazyLock::new(Map::new);

/// An event in the form in which rules read it.
pub(crate) struct Fields<'a> {
    ocsf: Value,
    pub event: &'a Event,
}

impl<'a> Fields<'a> {
    pub fn of(event: &'a Event) -> Self {
        Self {
            ocsf: serde_json::to_value(&event.ocsf).expect("OCSF fields are valid JSON"),
            event,
        }
    }

    pub fn all(&self) -> Values<'_> {
        Values {
            ocsf: &self.ocsf,
            unmapped: &self.event.unmapped,
        }
    }
}

/// What a condition looks at: a whole event, or one item of a list in it.
#[derive(Clone, Copy)]
pub(crate) struct Values<'a> {
    ocsf: &'a Value,
    unmapped: &'a Map<String, Value>,
}

impl<'a> Values<'a> {
    pub fn at(self, field: &FieldPath) -> Vec<&'a Value> {
        values_at(self.ocsf, self.unmapped, field)
    }

    pub fn has_something_at(self, field: &FieldPath) -> bool {
        has_something_at(self.ocsf, self.unmapped, field)
    }

    /// Paths in an item start at the item.
    pub fn items_at(self, list: &FieldPath) -> impl Iterator<Item = Values<'a>> {
        let items = everything_at(self.ocsf, self.unmapped, list).into_iter();
        items.map(|item| Values {
            ocsf: item,
            unmapped: &NOTHING,
        })
    }
}

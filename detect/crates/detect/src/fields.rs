use serde_json::Value;
use siem_contracts::event_fields::{has_something_at, values_at};
use siem_contracts::{Event, FieldPath};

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

    pub fn values_at(&self, field: &FieldPath) -> Vec<&Value> {
        values_at(&self.ocsf, &self.event.unmapped, field)
    }

    pub fn has_something_at(&self, field: &FieldPath) -> bool {
        has_something_at(&self.ocsf, &self.event.unmapped, field)
    }
}

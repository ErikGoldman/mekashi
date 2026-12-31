use siem_contracts::interfaces::Kv;
use siem_contracts::settings::{default_event_times, own_or_global};
use siem_contracts::{
    EventSettings, EventTimesSetting, GroupFieldsSetting, IndexFieldsSetting, IndexType, Result,
    SourceId, SourceScope,
};

use crate::event_times::event_time_settings;
use crate::group_fields::group_field_settings;
use siem_contracts::indexed_values::index_types;

use crate::index_settings::{index_field_settings, indexed_places};

/// What people have set about the events of all sources.
pub(crate) struct AllEventSettings {
    group_fields: Vec<GroupFieldsSetting>,
    index_types: Vec<IndexType>,
    index_fields: Vec<IndexFieldsSetting>,
    event_times: Vec<EventTimesSetting>,
}

impl AllEventSettings {
    pub async fn load(kv: &dyn Kv) -> Result<Self> {
        Ok(Self {
            group_fields: group_field_settings(kv).await?,
            index_types: index_types(kv).await?,
            index_fields: index_field_settings(kv).await?,
            event_times: event_time_settings(kv).await?,
        })
    }

    /// Of group fields and times, a source has its own setting or else the global one. Index fields add up, because one
    /// more place to search harms nobody.
    pub fn of(&self, source_id: &SourceId) -> EventSettings {
        let own = SourceScope::Source(source_id.clone());
        let group_fields = own_or_global(&self.group_fields, |it| &it.scope, &own);
        let event_times = own_or_global(&self.event_times, |it| &it.scope, &own);
        let event_times = event_times.cloned().unwrap_or_else(default_event_times);
        let index_fields = [SourceScope::Global, own].into_iter().flat_map(|scope| {
            let of_scope = self.index_fields.iter().filter(move |it| it.scope == scope);
            of_scope.flat_map(|setting| setting.index_fields.clone())
        });
        EventSettings {
            group_fields: group_fields.map_or(Vec::new(), |setting| setting.group_fields.clone()),
            indexed_places: indexed_places(index_fields, &self.index_types),
            max_hours_late: event_times.max_hours_late,
            max_minutes_ahead: event_times.max_minutes_ahead,
            otherwise: event_times.otherwise,
        }
    }
}

//! Notices logs whose time cannot be right. They would be stored under a wrong day, where nobody looks for them.

use siem_contracts::interfaces::Kv;
use siem_contracts::settings::all_records;
use siem_contracts::{
    EventSettings, EventTimesSetting, ParserTest, Result, SettingEditor, SettingName, SourceId,
    SourceScope, Timestamp, UnlikelyTime, kv_keys,
};

use crate::runtime::ParsedEvent;

const MINUTE_MS: i64 = 60_000;
const HOUR_MS: i64 = 60 * MINUTE_MS;
/// Where OCSF has the time that the source wrote.
const ORIGINAL_TIME: &str = "original_time";
/// How the error of such a log starts.
pub const UNLIKELY_TIME: &str = "unlikely time";

/// Why a log gives no events.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Unreadable {
    /// The repair and people see it.
    pub problem: String,
    /// The hostname in the first event that was refused, or empty text.
    pub machine: String,
}

/// Also puts the time of arrival into events that have an unlikely one, if people want that.
pub(crate) fn check_times(
    settings: &EventSettings,
    mut events: Vec<ParsedEvent>,
    received_at: &Timestamp,
) -> std::result::Result<Vec<ParsedEvent>, Unreadable> {
    for event in &mut events {
        let Some(problem) = unlikely_time(settings, &event.event_time, received_at) else {
            continue;
        };
        match settings.otherwise {
            UnlikelyTime::Fail => {
                let machine = machine_of(event);
                return Err(Unreadable { problem, machine });
            }
            UnlikelyTime::UseArrival => use_arrival(event, received_at),
        }
    }
    Ok(events)
}

/// Says what is wrong with the time. None if nothing is.
pub(crate) fn unlikely_time(
    settings: &EventSettings,
    event_time: &Timestamp,
    received_at: &Timestamp,
) -> Option<String> {
    let received_ms = received_at
        .unix_ms()
        .expect("the endpoint's clock wrote it");
    let event_ms = event_time.unix_ms().expect("the runtime checked it");
    let (ms_late, ms_ahead) = (received_ms - event_ms, event_ms - received_ms);
    let (max_hours, max_minutes) = (
        u64::from(settings.max_hours_late) as i64,
        u64::from(settings.max_minutes_ahead) as i64,
    );
    let time = event_time.as_str();
    if ms_late > max_hours * HOUR_MS {
        let hours = ms_late / HOUR_MS;
        return Some(format!(
            "{UNLIKELY_TIME}: event_time is {time}, {hours} hours before the log arrived, and at most {max_hours} are \
             allowed"
        ));
    }
    (ms_ahead > max_minutes * MINUTE_MS).then(|| {
        let minutes = ms_ahead / MINUTE_MS;
        format!(
            "{UNLIKELY_TIME}: event_time is {time}, {minutes} minutes after the log arrived, and at most {max_minutes} \
             are allowed"
        )
    })
}

/// Whether a log failed because of its time, and not because no parser understands it.
pub(crate) fn is_about_time(error: &str) -> bool {
    error.starts_with(UNLIKELY_TIME)
}

/// What a proposed parser makes of a sample that failed with this error. The error is for its author.
pub(crate) fn check_proposed_times(
    settings: &EventSettings,
    error: &str,
    ParserTest {
        received_at,
        expected_events,
        ..
    }: &ParserTest,
) -> std::result::Result<(), String> {
    let is_made_up = |time: &Timestamp| is_about_time(error) && time == received_at;
    for event in expected_events {
        if is_made_up(&event.event_time) {
            return Err(
                "event_time is the time of arrival. The log has another one, and only a person may ignore it"
                    .to_owned(),
            );
        }
        if settings.otherwise == UnlikelyTime::Fail
            && let Some(problem) = unlikely_time(settings, &event.event_time, received_at)
        {
            return Err(problem);
        }
    }
    Ok(())
}

fn machine_of(event: &ParsedEvent) -> String {
    let device = event.ocsf.extra.get("device");
    let hostname = device.and_then(|it| it.get("hostname")?.as_str());
    hostname.unwrap_or_default().trim().to_lowercase()
}

fn use_arrival(event: &mut ParsedEvent, received_at: &Timestamp) {
    let original = std::mem::replace(&mut event.event_time, received_at.clone());
    let metadata = &mut event.ocsf.metadata.extra;
    metadata
        .entry(ORIGINAL_TIME)
        .or_insert_with(|| original.to_string().into());
}

/// The setting for all sources, and that of each source that has its own.
pub async fn event_time_settings(kv: &dyn Kv) -> Result<Vec<EventTimesSetting>> {
    all_records(kv, kv_keys::EVENT_TIMES).await
}

/// Logs that failed because of their time are read again in a moment.
pub async fn save_event_times(
    editor: &SettingEditor<'_>,
    setting: &EventTimesSetting,
) -> Result<()> {
    let key = kv_keys::event_times(&setting.scope);
    editor.save(SettingName::EventTimes, &key, setting).await
}

/// The source follows the setting for all sources again.
pub async fn remove_own_event_times(editor: &SettingEditor<'_>, source_id: SourceId) -> Result<()> {
    let key = kv_keys::event_times(&SourceScope::Source(source_id));
    editor.remove(SettingName::EventTimes, &key).await
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const ARRIVAL: &str = "2026-01-15T12:00:00.000Z";

    fn checked(
        time: &str,
        otherwise: UnlikelyTime,
    ) -> std::result::Result<ParsedEvent, Unreadable> {
        let event = serde_json::from_value(json!({
            "event_time": time,
            "ocsf": {
                "category_uid": 0, "class_uid": 0, "activity_id": 0, "type_uid": 0, "severity_id": 1,
                "metadata": { "version": "1.3.0", "product": { "name": "p", "vendor_name": "v" } },
                "device": { "hostname": "Web-1" },
            },
            "unmapped": {},
        }));
        let settings = serde_json::from_value(json!({
            "group_fields": [], "indexed_places": [], "max_hours_late": 168, "max_minutes_ahead": 10,
            "otherwise": otherwise,
        }));
        let received_at = ARRIVAL.parse().unwrap();
        let events = check_times(&settings.unwrap(), vec![event.unwrap()], &received_at);
        Ok(events?.remove(0))
    }

    #[test]
    fn only_likely_times_pass() {
        for (time, is_likely) in [
            ("2026-01-08T12:00:00.000Z", true),
            ("2026-01-08T11:59:59.999Z", false),
            ("2026-01-15T12:10:00.000Z", true),
            ("2026-01-15T12:10:00.001Z", false),
            ("1970-01-21T11:11:11.000Z", false),
        ] {
            let event = checked(time, UnlikelyTime::Fail);
            assert_eq!(event.is_ok(), is_likely, "{time}");
        }
        let refused = checked("2025-01-15T12:00:00.000Z", UnlikelyTime::Fail).unwrap_err();
        assert_eq!(
            refused.problem,
            "unlikely time: event_time is 2025-01-15T12:00:00.000Z, 8760 hours before the log arrived, and at most \
             168 are allowed"
        );
        assert_eq!(refused.machine, "web-1");
        assert!(is_about_time(&refused.problem));
    }

    #[test]
    fn the_time_of_arrival_can_take_its_place_and_the_other_one_stays() {
        let event = checked("2025-01-15T12:00:00.000Z", UnlikelyTime::UseArrival).unwrap();
        assert_eq!(event.event_time.as_str(), ARRIVAL);
        let original = &event.ocsf.metadata.extra[ORIGINAL_TIME];
        assert_eq!(original, "2025-01-15T12:00:00.000Z");
        let event = checked(ARRIVAL, UnlikelyTime::UseArrival).unwrap();
        assert!(event.ocsf.metadata.extra.is_empty());
    }
}

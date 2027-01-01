use std::collections::VecDeque;
use std::fmt::Debug;
use std::sync::{Arc, Mutex};

use serde::Serialize;
use serde_json::{Map, Value};
use siem_contracts::interfaces::Clock;
use siem_contracts::{SystemClock, Timestamp};
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;

/// Whoever runs the system has to look at each message that has this. CloudWatch looks for the same on AWS.
const ALARM: &str = "alarm: ";
const ALARMS_SHOWN: usize = 200;

/// What the program said that somebody who runs it has to look at. It never goes into the pipeline, where its users would
/// see it. It is gone after a restart, but not from the output of the program.
#[derive(Clone, Default)]
pub struct HeardAlarms(Arc<Mutex<VecDeque<Alarm>>>);

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Alarm {
    pub component: String,
    pub fields: Map<String, Value>,
    pub first_at: Timestamp,
    pub last_at: Timestamp,
    pub times: u64,
}

/// Hears what the program writes to its output, and keeps each alarm.
pub struct AlarmListener {
    pub heard: HeardAlarms,
    pub clock: Arc<dyn Clock>,
}

/// Writes everything to the output of the program, and hears the alarms among it. Only for the start of a program.
pub fn log_to_stderr_and_hear_alarms() -> HeardAlarms {
    let heard = HeardAlarms::default();
    let listener = AlarmListener {
        heard: heard.clone(),
        clock: Arc::new(SystemClock),
    };
    let output = tracing_subscriber::fmt::layer().with_writer(std::io::stderr);
    tracing_subscriber::registry()
        .with(output.with_filter(LevelFilter::INFO))
        // Without this, every small message of every library would be made only to be thrown away.
        .with(listener.with_filter(LevelFilter::WARN))
        .init();
    heard
}

impl HeardAlarms {
    /// The newest first.
    pub fn all(&self) -> Vec<Alarm> {
        let alarms = self.0.lock().expect("nobody panics with it");
        alarms.iter().cloned().collect()
    }

    /// The same alarm again is only counted. Otherwise a stage that fails all the time would hide the others.
    fn add(&self, component: &str, fields: Map<String, Value>, now: Timestamp) {
        let mut alarms = self.0.lock().expect("nobody panics with it");
        let known = alarms
            .iter()
            .position(|it| it.component == component && it.fields == fields);
        let known = known.and_then(|index| alarms.remove(index));
        let (first_at, times) =
            known.map_or_else(|| (now.clone(), 0), |it| (it.first_at, it.times));
        alarms.push_front(Alarm {
            component: component.to_owned(),
            fields,
            first_at,
            last_at: now,
            times: times + 1,
        });
        alarms.truncate(ALARMS_SHOWN);
    }
}

impl<S: Subscriber> Layer<S> for AlarmListener {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let mut fields = Fields::default();
        event.record(&mut fields);
        if fields.have_an_alarm() {
            let target = event.metadata().target();
            let component = target.split("::").next().unwrap_or_default();
            self.heard.add(component, fields.0, self.clock.now());
        }
    }
}

#[derive(Default)]
struct Fields(Map<String, Value>);

impl Fields {
    /// The message can say so, or an error beside it.
    fn have_an_alarm(&self) -> bool {
        let mut texts = self.0.values().filter_map(Value::as_str);
        texts.any(|text| text.contains(ALARM))
    }

    fn insert(&mut self, field: &Field, value: Value) {
        self.0.insert(field.name().to_owned(), value);
    }
}

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        self.insert(field, format!("{value:?}").into());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.insert(field, value.into());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.insert(field, value.into());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.insert(field, value.into());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.insert(field, value.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use siem_contracts::testing::ManualClock;

    fn ring(source_id: &str) {
        tracing::error!(source_id, left_out = 7, "alarm: too many machines");
    }

    #[test]
    fn a_repeated_alarm_is_counted() {
        let start: Timestamp = "2026-01-15T10:00:00.000Z".parse().unwrap();
        let clock = Arc::new(ManualClock::starting_at(&start));
        let heard = HeardAlarms::default();
        let listener = AlarmListener {
            heard: heard.clone(),
            clock: clock.clone(),
        };
        tracing::subscriber::with_default(tracing_subscriber::registry().with(listener), || {
            ring("a");
            ring("b");
            tracing::error!("nobody has to look at this");
            tracing::warn!(error = %"retryable: alarm: a check failed", "something was not checked");
            clock.advance_ms(1000);
            ring("a");
        });
        let alarms = heard.all();
        let [again, failed, other] = &alarms[..] else {
            panic!("{alarms:?}");
        };
        assert_eq!(again.fields["source_id"], "a");
        assert_eq!(again.fields["left_out"], 7);
        assert_eq!(again.component, "local_pipeline");
        assert_eq!((again.times, &again.first_at), (2, &start));
        assert_eq!(again.last_at, clock.now());
        assert_eq!(failed.fields["message"], "something was not checked");
        assert_eq!((&other.fields["source_id"], other.times), (&"b".into(), 1));
    }
}

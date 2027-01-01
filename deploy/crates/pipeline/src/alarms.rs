use std::collections::HashSet;
use std::fmt::{Debug, Write};
use std::sync::{Arc, Mutex};

use serde_json::{Map, Value};
use siem_contracts::SystemClock;
use siem_contracts::interfaces::{Clock, Kv};
use siem_contracts::own_logs::{OwnLog, OwnSource};
use tokio::sync::mpsc;
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;
use uuid::Uuid;

/// Somebody has to look at each message that starts like this.
const ALARM: &str = "alarm: ";
/// Text of a log can be in it, which can have any length.
const LONGEST_TEXT: usize = 4_000;
/// More at once are lost here, but not in the output of the program.
const WAITING_ALARMS: usize = 1_000;
const HOUR_MS: i64 = 60 * 60 * 1000;

/// Hears what the program writes to its output, and hands on each alarm.
///
/// A place in the code is heard once an hour for each source. So an alarm about the logs of alarms cannot cause ever more
/// of them, and a stage that fails all the time does not fill the table.
struct AlarmListener {
    heard: mpsc::Sender<OwnLog>,
    clock: Arc<dyn Clock>,
    this_hour: Mutex<Hour>,
}

/// Puts the alarms where [`OwnLogSender`](ingest::OwnLogSender) finds them.
pub struct AlarmRecorder {
    heard: mpsc::Receiver<OwnLog>,
}

#[derive(Default)]
struct Hour {
    number: i64,
    /// The place in the code, and the source.
    heard: HashSet<(String, Option<String>)>,
}

/// Writes everything to the output of the program, and hears the alarms among it. Only for the start of a program.
pub fn log_to_stderr_and_hear_alarms() -> AlarmRecorder {
    let (listener, recorder) = alarms(Arc::new(SystemClock));
    let output = tracing_subscriber::fmt::layer().with_writer(std::io::stderr);
    tracing_subscriber::registry()
        .with(output.with_filter(LevelFilter::INFO))
        // Without this, every small message of every library would be made only to be thrown away.
        .with(listener.with_filter(LevelFilter::WARN))
        .init();
    recorder
}

fn alarms(clock: Arc<dyn Clock>) -> (AlarmListener, AlarmRecorder) {
    let (sender, receiver) = mpsc::channel(WAITING_ALARMS);
    let listener = AlarmListener {
        heard: sender,
        clock,
        this_hour: Mutex::default(),
    };
    (listener, AlarmRecorder { heard: receiver })
}

impl AlarmRecorder {
    /// Ends when nobody listens any more.
    pub async fn keep_recording(mut self, kv: Arc<dyn Kv>) {
        while let Some(alarm) = self.heard.recv().await {
            record(&*kv, &alarm).await;
        }
    }

    /// For a program that is about to end.
    pub async fn record_what_was_heard(mut self, kv: Arc<dyn Kv>) {
        while let Ok(alarm) = self.heard.try_recv() {
            record(&*kv, &alarm).await;
        }
    }
}

async fn record(kv: &dyn Kv, alarm: &OwnLog) {
    let id = Uuid::new_v4().simple().to_string();
    if let Err(error) = alarm.leave(kv, &id).await {
        // No alarm, because it would end here again.
        tracing::error!(%error, "an alarm is only in this output");
    }
}

impl<S: Subscriber> Layer<S> for AlarmListener {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let mut fields = Fields::default();
        event.record(&mut fields);
        let Some(mut fields) = fields.of_alarm() else {
            return;
        };
        let now = self.clock.now();
        let about = event.metadata();
        let place = format!("{}:{}", about.target(), about.line().unwrap_or_default());
        let source_id = fields.get("source_id").and_then(Value::as_str);
        let hour = now.unix_ms().unwrap_or_default() / HOUR_MS;
        let mut this_hour = self.this_hour.lock().expect("nobody panics with it");
        if !this_hour.is_first(hour, (place, source_id.map(str::to_owned))) {
            return;
        }
        let component = about.target().split("::").next().unwrap_or_default();
        fields.insert("component".to_owned(), component.into());
        fields.insert("kind".to_owned(), "alarm".into());
        // It fails only if very many wait.
        let _ = self
            .heard
            .try_send(OwnLog::new(OwnSource::System, now, fields));
    }
}

impl Hour {
    fn is_first(&mut self, hour: i64, alarm: (String, Option<String>)) -> bool {
        if self.number != hour {
            *self = Self {
                number: hour,
                heard: HashSet::new(),
            };
        }
        self.heard.insert(alarm)
    }
}

#[derive(Default)]
struct Fields(Map<String, Value>);

impl Fields {
    /// None if it is no alarm. The message can say so, or an error beside it.
    fn of_alarm(mut self) -> Option<Map<String, Value>> {
        let is_alarm = |value: &Value| value.as_str().is_some_and(|it| it.starts_with(ALARM));
        if !self.0.values().any(is_alarm) {
            return None;
        }
        let message = self.0.entry("message").or_insert_with(|| "an alarm".into());
        if let Some(text) = message.as_str().and_then(|text| text.strip_prefix(ALARM)) {
            *message = text.into();
        }
        Some(self.0)
    }

    fn insert(&mut self, field: &Field, value: Value) {
        self.0.insert(field.name().to_owned(), value);
    }
}

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        let mut text = String::new();
        write!(text, "{value:?}").expect("a text takes everything");
        self.record_str(field, &text);
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        let text: String = value.chars().take(LONGEST_TEXT).collect();
        self.insert(field, text.into());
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
    fn an_alarm_is_heard_once_an_hour_for_each_source() {
        let now = "2026-01-15T10:00:00.000Z".parse().unwrap();
        let clock = Arc::new(ManualClock::starting_at(&now));
        let (listener, mut recorder) = alarms(clock.clone());
        let output = tracing_subscriber::registry().with(listener);
        tracing::subscriber::with_default(output, || {
            ring("a");
            ring("a");
            ring("b");
            tracing::error!("nobody has to look at this");
            tracing::warn!(error = %"alarm: a check failed", "something was not checked");
            clock.advance_ms(HOUR_MS);
            ring("a");
        });
        let mut heard = Vec::new();
        while let Ok(alarm) = recorder.heard.try_recv() {
            assert_eq!(alarm.source_id, OwnSource::System.id());
            assert_eq!(alarm.fields["kind"], "alarm");
            assert_eq!(alarm.fields["component"], "pipeline");
            let message = alarm.fields["message"].as_str().unwrap().to_owned();
            heard.push((message, alarm.fields.get("source_id").cloned()));
        }
        let of = |source_id: &str| ("too many machines".to_owned(), Some(source_id.into()));
        let failed = ("something was not checked".to_owned(), None);
        assert_eq!(heard, [of("a"), of("b"), failed, of("a")]);
    }
}

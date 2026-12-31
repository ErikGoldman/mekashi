use std::collections::BTreeSet;
use std::num::NonZeroU64;

use siem_contracts::identity::signal_id;
use siem_contracts::{
    Alert, AlertKind, Entity, Event, ExpectedSender, Id, NonEmptyText, SchemaVersion, Severity,
    Sha256, Signal, SignalEntity, SourceId, TimeWindow, Timestamp, TraceId,
};

use crate::candidates::Candidate;
use crate::{LogSpending, SlowAttack, SourceVolume, VolumeChange, VolumeChangeKind};

/// Of more events, a signal names the newest. Otherwise its message could get too large for a queue.
const MAX_EVENTS_NAMED: usize = 1_000;
const SILENCE_RULE: &str = "nothing_arrives";
pub(crate) const SLOW_ATTACK_RULE: &str = "slow_attack";

/// The signal of a candidate whose match the event at `last` completes. None if there is no such event.
pub(crate) fn signal(candidate: &Candidate, last: usize, is_replay: bool) -> Option<Signal> {
    let ((_, completing), before) = candidate.events.get(..=last)?.split_last()?;
    let counted = before.iter().rev();
    let counted = counted.filter(|(role, _)| role.counts());
    let counted = counted.map(|(_, event)| event).take(MAX_EVENTS_NAMED - 1);
    let matched: Vec<&Event> = counted.chain([completing]).collect();

    let event_ids: BTreeSet<&Sha256> = matched.iter().map(|event| &event.event_id).collect();
    let event_ids: Vec<Sha256> = event_ids.into_iter().cloned().collect();
    let entities = matched.iter().flat_map(|event| &event.entities);
    let entities: BTreeSet<(&str, &str)> = entities
        .map(|entity| (entity.type_.as_str(), entity.value.as_str()))
        .collect();
    let entities: Vec<Entity> = entities
        .into_iter()
        .map(|(entity_type, value)| Entity {
            type_: entity_type.parse().expect("an event has it"),
            value: value.parse().expect("an event has it"),
        })
        .collect();

    let (rule, window) = (&candidate.rule, &candidate.window);
    let version = rule.rule_version.get();
    Some(Signal {
        schema_version: version_1(),
        trace_id: completing.trace_id.clone(),
        signal_id: signal_id(&rule.rule_id, version, window, &event_ids, &entities),
        rule_id: rule.rule_id.clone(),
        rule_version: rule.rule_version,
        window: window.clone(),
        event_ids,
        source_id: rule.source_id.clone(),
        entities,
        severity: rule.severity,
        mandatory_alert: rule.mandatory_alert,
        event_time: completing.event_time.clone(),
        is_replay,
    })
}

pub(crate) fn alert(title: &NonEmptyText, signal: &Signal, created_at: Timestamp) -> Alert {
    let entities = signal.entities.iter();
    let entities: Vec<String> = entities
        .map(|entity| format!("{} {}", entity.type_.as_str(), entity.value.as_str()))
        .collect();
    let body = format!(
        "Rule {} found this in {} at {}. {}",
        signal.rule_id.as_str(),
        signal.source_id.as_str(),
        signal.event_time.as_str(),
        entities.join(", ")
    );
    Alert {
        schema_version: version_1(),
        trace_id: signal.trace_id.clone(),
        alert_id: Id::try_from(signal.signal_id.as_str()).expect("hex digits"),
        kind: AlertKind::MandatoryAlert,
        severity: signal.severity,
        title: title.clone(),
        body: body.trim_end().parse().expect("it is not empty"),
        link: None,
        created_at,
    }
}

pub(crate) fn entity_rows(signal: &Signal) -> Vec<SignalEntity> {
    let entities = signal.entities.iter();
    let rows = entities.map(|entity| SignalEntity {
        schema_version: version_1(),
        trace_id: signal.trace_id.clone(),
        entity_type: entity.type_.clone(),
        entity_value: entity.value.clone(),
        event_time: signal.event_time.clone(),
        signal_id: signal.signal_id.clone(),
        source_id: signal.source_id.clone(),
        rule_id: signal.rule_id.clone(),
        severity: signal.severity,
    });
    rows.collect()
}

/// The same silence always gives the same signal.
pub(crate) fn silence_signal(sender: &ExpectedSender, window: &TimeWindow) -> Signal {
    let entity = sender.entity.clone();
    let entity = entity.unwrap_or_else(|| whole_source(&sender.source_id));
    signal_of_check(SILENCE_RULE, window, &sender.source_id, entity)
}

/// The same finding always gives the same signal.
pub(crate) fn slow_attack_signal(found: &SlowAttack) -> Signal {
    let entity = found.entity.clone();
    signal_of_check(SLOW_ATTACK_RULE, &found.window, &found.source_id, entity)
}

/// The same finding always gives the same signal.
pub(crate) fn volume_signal(change: &VolumeChange) -> Signal {
    let rule_id = match change.kind {
        VolumeChangeKind::Drop => "volume_drop",
        VolumeChangeKind::Surge => "volume_surge",
    };
    let source_id = &change.volume.source_id;
    Signal {
        // It costs money from now on, whether or not it is an attack.
        mandatory_alert: change.kind == VolumeChangeKind::Surge,
        ..signal_of_check(rule_id, &change.window, source_id, whole_source(source_id))
    }
}

/// `spending` is None if nobody knows it.
pub(crate) fn surge_alert(
    signal: &Signal,
    volume: &SourceVolume,
    spending: Option<LogSpending>,
    created_at: Timestamp,
) -> Alert {
    let usual = volume.usual.iter().max().copied().unwrap_or(0);
    let source_id = signal.source_id.as_str();
    let cost = more_a_day(volume.logs.saturating_sub(usual), spending).map_or_else(
        || "What that costs is not known yet.".to_owned(),
        |cost| format!("If it goes on, it costs about {cost} more a day."),
    );
    let body = format!(
        "{source_id} sent {} logs in the hour before {}. In the same hour of the last {} days it sent at most {usual}. {cost}",
        volume.logs,
        signal.window.end.as_str(),
        volume.usual.len(),
    );
    let title = format!("{source_id} suddenly sends far more logs");
    Alert {
        body: body.parse().expect("it is not empty"),
        ..alert(&title.parse().expect("it is not empty"), signal, created_at)
    }
}

/// At the average cost of a log. None if nothing was spent yet.
fn more_a_day(logs_an_hour: u64, spending: Option<LogSpending>) -> Option<String> {
    let LogSpending {
        cost_microusd,
        logs,
    } = spending.filter(|known| known.cost_microusd > 0 && known.logs > 0)?;
    let microusd = u128::from(logs_an_hour) * 24 * u128::from(cost_microusd) / u128::from(logs);
    let cents = microusd / 10_000;
    Some(format!("${}.{:02}", cents / 100, cents % 100))
}

fn whole_source(source_id: &SourceId) -> Entity {
    Entity {
        type_: "source".parse().expect("a valid type"),
        value: source_id.as_str().parse().expect("it is not empty"),
    }
}

fn signal_of_check(
    rule_id: &str,
    window: &TimeWindow,
    source_id: &SourceId,
    entity: Entity,
) -> Signal {
    let rule_id: Id = rule_id.parse().expect("a valid ID");
    let entities = vec![entity];
    let signal_id = signal_id(&rule_id, 1, window, &[], &entities);
    Signal {
        schema_version: version_1(),
        trace_id: TraceId::try_from(&signal_id[..32]).expect("hex digits"),
        signal_id,
        rule_id,
        rule_version: NonZeroU64::MIN,
        window: window.clone(),
        event_ids: Vec::new(),
        source_id: source_id.clone(),
        entities,
        severity: Severity::Medium,
        mandatory_alert: false,
        event_time: window.end.clone(),
        is_replay: false,
    }
}

pub(crate) fn version_1() -> SchemaVersion {
    SchemaVersion::try_from(1).expect("version 1 exists")
}

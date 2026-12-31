//! What people set about the events of a source: which values can be found, and which times are likely.

use parsers::{
    IndexSettingError, fields_of, preview_index, save_event_times, save_group_fields,
    save_index_fields, save_index_types,
};
use serde_json::{Value, json};
use siem_contracts::testing::test_editor;
use siem_contracts::{
    EventTimesSetting, IndexFieldsSetting, IndexTypesSetting, SourceScope, UnlikelyTime, kv_keys,
};

use crate::repair::{Repair, SOURCE, UP_TO_DATE, WAITING, agrees, source};
use crate::stores::golden_json;
use siem_contracts::indexed_values::index_types;
use siem_contracts::settings::default_event_times;

/// Reads logs such as `12/01/2026 ann@example.com`, and takes the first number for the day or the month.
fn program(event_time: &str) -> String {
    format!(
        r#"found = parse_regex!(.body, r'^(?P<date>\S+) (?P<email>\S+)$')
arrival = parse_timestamp!(.received_at, "%+")
day_first = parse_timestamp(found.date + " 00:00:00Z", "%d/%m/%Y %T%#z") ?? arrival
month_first = parse_timestamp(found.date + " 00:00:00Z", "%m/%d/%Y %T%#z") ?? arrival
[{{
    "event_time": {event_time},
    "ocsf": {{
        "category_uid": 0, "class_uid": 0, "activity_id": 0, "type_uid": 0, "severity_id": 1,
        "metadata": {{"version": "1.3.0", "product": {{"name": "p", "vendor_name": "v"}}}},
        "device": {{"hostname": "Web-1"}},
        "message": found.email
    }},
    "unmapped": {{"date": found.date}},
}}]"#
    )
}

fn proposal(event_time: &str, expected_time: &str) -> Value {
    let field = json!({ "event": 0, "path": "event_time", "value": expected_time });
    json!({
        "action": "propose",
        "program": program(event_time),
        "expectations": [{ "sample": 0, "events": 1, "fields": [field] }],
        "answer_to_reviewer": "",
    })
}

/// The parser takes the first number for the month.
async fn with_month_first() -> Repair {
    let repair = Repair::new().await;
    let program = program("month_first");
    repair.stores.set_parser(SOURCE, 1, &program).await;
    repair
}

async fn times(repair: &Repair) -> Vec<String> {
    let events = repair.stores.output().await.events;
    events.iter().map(|it| it.event_time.to_string()).collect()
}

fn own() -> SourceScope {
    SourceScope::Source(source())
}

async fn save_times(repair: &Repair, change: impl FnOnce(&mut EventTimesSetting)) {
    let mut setting = EventTimesSetting {
        scope: own(),
        ..default_event_times()
    };
    change(&mut setting);
    let editor = test_editor(&*repair.stores.kv, &*repair.clock);
    save_event_times(&editor, &setting).await.unwrap();
}

async fn apply(repair: &Repair) -> usize {
    let applied = repair.repairer.promoter.apply_settings().await;
    applied.unwrap()
}

#[tokio::test]
async fn a_model_repairs_a_parser_that_reads_the_time_wrongly() {
    let repair = with_month_first().await;
    // The log arrived on January 15.
    repair.receive(&["12/01/2026 ann@example.com"]).await;
    let output = repair.stores.output().await;
    assert_eq!(output.events, []);
    let failure = &output.failures[0];
    assert!(
        failure
            .error
            .starts_with("unlikely time: event_time is 2026-12-01T")
    );
    assert_eq!(failure.machine, "web-1");

    repair.accept_from("high").await;
    repair.plan(proposal("month_first", "2026-12-01T00:00:00.000Z"));
    repair.plan(proposal("arrival", "2026-01-15T12:00:00.000Z"));
    repair.plan(proposal("day_first", "2026-01-12T00:00:00.000Z"));
    repair.plan_review(agrees("high"));
    assert_eq!(repair.repair().await, UP_TO_DATE);
    assert!(repair.shown(1).contains("unlikely time"));
    assert!(repair.shown(2).contains("only a person may ignore it"));
    repair.stores.run_worker().await;
    assert_eq!(times(&repair).await, ["2026-01-12T00:00:00.000Z"]);
}

#[tokio::test]
async fn a_person_decides_about_logs_that_really_have_an_unlikely_time() {
    let repair = with_month_first().await;
    repair.receive(&["01/15/2025 ann@example.com"]).await;
    repair.stores.output().await;
    repair.plan(json!({ "action": "give_up", "reason": "the log says 2025" }));
    assert_eq!(repair.repair().await, WAITING);
    let alerts = repair.alerts().await;
    let title = "Some logs of app have a time that cannot be right";
    assert_eq!(alerts[0].title.as_str(), title);
    assert_eq!(apply(&repair).await, 0);

    save_times(&repair, |it| it.otherwise = UnlikelyTime::UseArrival).await;
    assert_eq!(apply(&repair).await, 1);
    assert_eq!(apply(&repair).await, 0, "once is enough");
    let active = repair.active().await;
    assert_eq!(active.promotion_seq.get(), 2);
    assert_eq!(active.only_settings_changed, Some(true));
    repair.clock.advance_ms(30 * 60 * 1000);
    assert_eq!(repair.repair().await, UP_TO_DATE);
    repair.stores.run_worker().await;
    let events = repair.stores.output().await.events;
    assert_eq!(events[0].event_time, events[0].received_at);
    let original = &events[0].ocsf.metadata.extra["original_time"];
    assert_eq!(original, "2025-01-15T00:00:00.000Z");
    assert_eq!(repair.unread().await, None);
    let alerts = repair.alerts().await;
    assert!(alerts[0].body.contains("a person changed the settings"));
}

#[tokio::test]
async fn a_source_can_allow_older_logs() {
    let repair = with_month_first().await;
    save_times(&repair, |it| {
        it.max_hours_late = 9000.try_into().unwrap();
    })
    .await;
    assert_eq!(apply(&repair).await, 1);
    repair.receive(&["01/15/2025 ann@example.com"]).await;
    assert_eq!(times(&repair).await, ["2025-01-15T00:00:00.000Z"]);
}

/// Otherwise two workers that read the same file could make different events of it, and Storage could take the events
/// from one of them and the failures from the other.
#[tokio::test]
async fn one_version_always_has_the_same_settings() {
    let repair = with_month_first().await;
    save_times(&repair, |it| it.otherwise = UnlikelyTime::UseArrival).await;
    repair.receive(&["01/15/2025 ann@example.com"]).await;
    let before = repair.stores.output().await;
    assert_eq!((before.events.len(), before.failures.len()), (0, 1));
    assert_eq!(before.batches[0].promotion_seq, 1);

    assert_eq!(apply(&repair).await, 1);
    let promoter = &repair.repairer.promoter;
    let back = promoter
        .roll_back(&source(), 1.try_into().unwrap(), &"alex".parse().unwrap())
        .await;
    assert_eq!(back.unwrap().get(), 3);
    let active = repair.active().await;
    assert_eq!(active.settings.otherwise, UnlikelyTime::UseArrival);
    assert_eq!(active.only_settings_changed, None);
    assert_eq!(apply(&repair).await, 0);
}

#[tokio::test]
async fn a_damaged_setting_changes_nothing() {
    let repair = with_month_first().await;
    let before = repair.active().await;
    let key = kv_keys::group_fields(&own());
    repair.stores.write(&key, "damaged").await;
    let promoter = &repair.repairer.promoter;
    assert!(promoter.apply_settings().await.is_err());
    assert_eq!(repair.active().await, before);
    repair.receive(&["01/15/2026 ann@example.com"]).await;
    assert_eq!(repair.stores.output().await.events.len(), 1);
}

fn index_fields(scope: &SourceScope, fields: &[(&str, &str)]) -> IndexFieldsSetting {
    let fields = fields
        .iter()
        .map(|(field, index_type)| json!({ "field": field, "index_type": index_type }));
    serde_json::from_value(json!({
        "schema_version": 1, "scope": scope, "index_fields": fields.collect::<Vec<_>>(),
    }))
    .unwrap()
}

#[tokio::test]
async fn a_source_has_its_own_places_and_those_for_all() {
    let repair = with_month_first().await;
    let editor = test_editor(&*repair.stores.kv, &*repair.clock);
    let own = index_fields(&own(), &[("message", "email")]);
    save_index_fields(&editor, &own).await.unwrap();
    assert_eq!(apply(&repair).await, 1);
    repair.receive(&["01/15/2026 Ann@example.com"]).await;
    let events = repair.stores.output().await.events;
    let found: Vec<_> = events[0]
        .indexed_values
        .iter()
        .map(|it| (it.type_.as_str(), it.value.as_str()))
        .collect();
    assert_eq!(found, [("email", "ann@example.com"), ("hostname", "web-1")]);
    // They do not decide which signals belong together.
    assert_eq!(events[0].entities.len(), 1);

    let found = fields_of(&events);
    let message = found.iter().find(|it| it.field.as_str() == "message");
    assert_eq!(message.unwrap().examples, ["Ann@example.com"]);
    assert!(found.iter().any(|it| it.field.as_str() == "unmapped.date"));
    let types = index_types(&*repair.stores.kv).await.unwrap();
    let preview = preview_index(&events, &own.index_fields, &types);
    assert_eq!(preview.len(), 1);
    assert_eq!(preview[0].value.as_str(), "ann@example.com");
}

#[tokio::test]
async fn a_type_stays_as_long_as_a_place_needs_it() {
    let repair = with_month_first().await;
    let editor = test_editor(&*repair.stores.kv, &*repair.clock);
    let mut types: IndexTypesSetting = golden_json("index_types.json");
    let removed = types.index_types.remove(0);
    let saved = save_index_types(&editor, &types).await;
    assert!(matches!(saved, Err(IndexSettingError::StillUsed(name, _)) if name == removed.name));

    types.index_types.push(removed.clone());
    types.index_types.push(removed);
    let saved = save_index_types(&editor, &types).await;
    assert!(matches!(saved, Err(IndexSettingError::NamedTwice(_))));

    let unknown = index_fields(&own(), &[("message", "badge")]);
    let saved = save_index_fields(&editor, &unknown).await;
    assert!(matches!(saved, Err(IndexSettingError::UnknownType(_))));

    types.index_types.pop();
    let badge = json!({ "name": "badge", "comparison": "exact" });
    types
        .index_types
        .push(serde_json::from_value(badge).unwrap());
    save_index_types(&editor, &types).await.unwrap();
    save_index_fields(&editor, &unknown).await.unwrap();
}

#[tokio::test]
async fn new_group_fields_reach_old_events_with_a_replay() {
    let repair = with_month_first().await;
    repair.receive(&["01/15/2026 ann@example.com"]).await;
    repair.stores.output().await;
    let setting = serde_json::from_value(json!({
        "schema_version": 1, "scope": own(),
        "group_fields": [{ "field": "message", "entity_type": "user" }],
    }));
    let editor = test_editor(&*repair.stores.kv, &*repair.clock);
    save_group_fields(&editor, &setting.unwrap()).await.unwrap();
    apply(&repair).await;
    let promoter = &repair.repairer.promoter;
    assert_eq!(promoter.replay(&source(), 1).await.unwrap(), 1);
    repair.stores.run_worker().await;
    let output = repair.stores.output().await;
    assert_eq!(
        output.batches[0].promotion_seq, 2,
        "Storage ignores the same version"
    );
    assert_eq!(
        output.events[0].entities[0].value.as_str(),
        "ann@example.com"
    );
}

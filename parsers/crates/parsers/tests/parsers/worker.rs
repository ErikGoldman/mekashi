use std::sync::Arc;

use parsers::install_starter_parsers;
use siem_contracts::decisions::{Accounting, ParseAccounting, ParseOutput, ParsedRecord};
use siem_contracts::interfaces::{Kv, Queue};
use siem_contracts::testing::{FakeDecisionProgram, FaultTiming, Faults};
use siem_contracts::{ErrorKind, SourceId, SourceScope, kv_keys};

use crate::stores::{Stores, record};

const GOOD: &[u8] = b"<38>1 2026-01-15T12:00:00Z web sshd 1 - - hello";
const BAD: &[u8] = b"no syslog at all";

async fn with_starters() -> Stores {
    let stores = Stores::new().await;
    install_starter_parsers(&*stores.kv).await.unwrap();
    stores
}

#[tokio::test]
async fn every_record_becomes_events_or_a_failure() {
    let stores = with_starters().await;
    let two_lines = [GOOD, b"\n", GOOD].concat();
    let records = vec![
        record("syslog", "good", GOOD),
        record("syslog", "bad", BAD),
        record("syslog", "two", &two_lines),
        record("syslog", "bytes", &[0xff, 0xfe, 0x00]),
    ];
    stores.announce("syslog", records).await;
    stores.run_worker().await;

    let output = stores.output().await;
    let events: Vec<(&str, u64)> = output
        .events
        .iter()
        .map(|event| (event.record_id.as_str(), event.position))
        .collect();
    assert_eq!(events, [("good", 0), ("two", 0), ("two", 1)]);
    let failures: Vec<(&str, u64)> = output
        .failures
        .iter()
        .map(|failure| (failure.record_id.as_str(), failure.record_index))
        .collect();
    assert_eq!(failures, [("bad", 1), ("bytes", 3)]);
    let stat = &output.stats[0];
    assert_eq!(
        (stat.records_in, stat.records_out, stat.failures),
        (4, 2, 2)
    );
    assert_eq!(output.batches[0].failure_count, 2);
}

#[tokio::test]
async fn a_source_without_a_usable_parser_keeps_its_records_as_failures() {
    let stores = Stores::new().await;
    stores
        .set_parser("cloudtrail", 1, "this does not compile")
        .await;
    for source in ["syslog", "cloudtrail"] {
        stores
            .announce(source, vec![record(source, source, GOOD)])
            .await;
    }
    stores.run_worker().await;

    let output = stores.output().await;
    assert_eq!(output.events, []);
    assert_eq!(
        output.failures[0].error.as_str(),
        "the source has no parser"
    );
    assert!(output.failures[1].error.contains("does not compile"));
}

#[tokio::test]
async fn a_promoted_parser_is_used_at_once() {
    let stores = with_starters().await;
    stores
        .announce("syslog", vec![record("syslog", "1", GOOD)])
        .await;
    stores.run_worker().await;
    stores.set_parser("syslog", 2, "[]").await;
    stores
        .announce("syslog", vec![record("syslog", "2", GOOD)])
        .await;
    stores.run_worker().await;

    let output = stores.output().await;
    let versions: Vec<u64> = output.batches.iter().map(|b| b.promotion_seq).collect();
    assert_eq!(versions, [1, 2]);
    assert_eq!(output.failures[0].record_id.as_str(), "2");
}

#[tokio::test]
async fn a_damaged_setting_stops_parsing_instead_of_losing_entities() {
    let stores = with_starters().await;
    let source = SourceScope::Source(SourceId::try_from("syslog").unwrap());
    let key = kv_keys::group_fields(&source);
    stores
        .kv
        .put_if_absent(&key, "damaged", None)
        .await
        .unwrap();
    stores
        .announce("syslog", vec![record("syslog", "1", GOOD)])
        .await;
    stores.announced.deliver(&stores.worker, 1).await.unwrap();
    assert_eq!(stores.announced.waiting(), 1);
    assert_eq!(stores.parsed.waiting(), 0);
}

#[tokio::test]
async fn a_message_that_is_no_reference_is_a_dead_letter() {
    let stores = with_starters().await;
    stores.announced.send("{}").await.unwrap();
    stores.run_worker().await;
    assert_eq!(stores.announced.dead_letters().len(), 1);
}

fn faults<'a>(stores: &'a Stores, place: &str) -> &'a Faults {
    match place {
        "kv" => &stores.kv.faults,
        "blobs" => &stores.blobs.faults,
        "parsed" => &stores.parsed.faults,
        "staged_files" => &stores.staged_files.faults,
        "stats" => &stores.stats.faults,
        other => panic!("{other}"),
    }
}

/// The output holds each repeated message once, so equal output means that a retry repeats exactly
/// the same messages.
#[tokio::test]
async fn a_failure_at_any_step_changes_nothing_in_the_output() {
    let records = || vec![record("syslog", "good", GOOD), record("syslog", "bad", BAD)];
    let steps = [
        ("kv", "kv.get", 3),
        ("blobs", "blob.get", 1),
        ("blobs", "blob.put_new", 2),
        ("parsed", "queue.send", 1),
        ("staged_files", "queue.send", 1),
        ("stats", "queue.send", 1),
    ];
    for (place, operation, calls) in steps {
        for timing in [FaultTiming::Before, FaultTiming::After] {
            for failures in 1..=calls {
                let stores = with_starters().await;
                stores.announced.duplicate_next();
                stores.announce("syslog", records()).await;
                for _ in 0..failures {
                    faults(&stores, place).fail_next(operation, ErrorKind::Retryable, timing);
                }
                stores.run_worker().await;
                let output = stores.output().await;
                let name = format!("{failures} x {place} {operation} {timing:?}");
                assert_eq!(output.batches.len(), 1, "{name}");
                assert_eq!(output.events.len(), 1, "{name}");
                assert_eq!(output.failures.len(), 1, "{name}");
                assert_eq!(output.stats.len(), 1, "{name}");
            }
        }
    }
}

/// The program has no planned answer at first, as if it had crashed.
#[tokio::test]
async fn nothing_is_handed_on_unless_every_record_is_accounted_for() {
    let mut stores = with_starters().await;
    let accounting = Arc::new(FakeDecisionProgram::<ParseAccounting>::default());
    stores.worker.accounting = accounting.clone();
    let records = vec![record("syslog", "good", GOOD), record("syslog", "bad", BAD)];
    stores.announce("syslog", records).await;

    stores.announced.deliver(&stores.worker, 1).await.unwrap();
    accounting.answer_next(Accounting::Incomplete);
    stores.announced.deliver(&stores.worker, 1).await.unwrap();
    assert_eq!(stores.announced.waiting(), 1);
    assert_eq!(stores.parsed.waiting() + stores.staged_files.waiting(), 0);

    accounting.answer_next(Accounting::Complete);
    stores.announced.deliver(&stores.worker, 1).await.unwrap();
    assert_eq!(stores.parsed.waiting(), 1);
    let expected = ParseOutput {
        record_count: 2,
        event_count: 1,
        parsed: vec![ParsedRecord {
            record_index: 0,
            events: 1,
        }],
        failed: vec![1],
    };
    assert_eq!(accounting.questions(), vec![expected; 3]);
}

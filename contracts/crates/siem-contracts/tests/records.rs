//! Every sample record survives parsing and serializing, and every invalid one is rejected.

use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

fn read<T: DeserializeOwned>(path: &Path) -> T {
    let text = std::fs::read_to_string(path).unwrap();
    serde_json::from_str(&text).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn round_trip<T: DeserializeOwned + Serialize>(value: &Value) -> serde_json::Result<Value> {
    let record: T = serde_json::from_str(&value.to_string())?;
    serde_json::to_value(record)
}

macro_rules! round_trip_by_name {
    ($name:expr, $value:expr, [$($record:ident),* $(,)?]) => {
        match $name {
            $(stringify!($record) => round_trip::<siem_contracts::$record>($value),)*
            unknown => panic!("add {unknown} to this test"),
        }
    };
}

fn round_trip_named(name: &str, value: &Value) -> serde_json::Result<Value> {
    round_trip_by_name!(
        name,
        value,
        [
            Alert,
            AlertChannel,
            BatchCommitted,
            BudgetSetting,
            CaseHistory,
            CaseRequest,
            CommonEntity,
            CostLogEntry,
            Envelope,
            EnvelopeHeader,
            Event,
            EventTimesSetting,
            ExpectedSender,
            GroupFieldsSetting,
            GroupReview,
            GroupingSetting,
            IndexFieldsSetting,
            IndexTypesSetting,
            OpenParts,
            ParseFailure,
            ParsedBatch,
            ParserAcceptanceSetting,
            ParserProposal,
            ParserTest,
            RawObjectRef,
            RawTtlSetting,
            RegisteredModel,
            Report,
            SearchTask,
            SettingChange,
            Signal,
            SignalEntity,
            RawObjectStatus,
            ActiveParser,
            Source,
            SpendingLimitSetting,
            StageStat,
            TaskAssignment,
            TidiedFiles,
            TidyTask,
            Verdict,
        ]
    )
}

#[derive(Deserialize)]
struct Samples {
    valid: Vec<Value>,
    invalid: Vec<InvalidSample>,
}

#[derive(Deserialize)]
struct InvalidSample {
    why: String,
    value: Value,
}

#[test]
fn sample_records_round_trip_and_invalid_ones_are_rejected() {
    let mut wrongly_accepted = Vec::new();
    for entry in std::fs::read_dir(fixtures().join("records")).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_stem().unwrap().to_str().unwrap();
        let samples: Samples = read(&path);
        for value in &samples.valid {
            assert_eq!(&round_trip_named(name, value).unwrap(), value, "{name}");
        }
        for InvalidSample { why, value } in &samples.invalid {
            if round_trip_named(name, value).is_ok() {
                wrongly_accepted.push(format!("{name}: {why}"));
            }
        }
    }
    assert!(
        wrongly_accepted.is_empty(),
        "accepted {wrongly_accepted:#?}"
    );
}

#[test]
fn golden_records_round_trip() {
    for source in ["cloudtrail", "google_workspace", "syslog"] {
        for (file, record) in [
            ("envelopes.json", "Envelope"),
            ("events.json", "Event"),
            ("signals.json", "Signal"),
            ("signal_entities.json", "SignalEntity"),
        ] {
            let path = fixtures().join("golden").join(source).join(file);
            for value in read::<Vec<Value>>(&path) {
                assert_eq!(round_trip_named(record, &value).unwrap(), value);
            }
        }
    }
}

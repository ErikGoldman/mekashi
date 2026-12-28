//! Golden raw objects. `UPDATE_FIXTURES=1` rewrites them after a deliberate change.

mod fixture_files;

use serde_json::json;
use siem_contracts::decisions::{DecisionProgram, FramingAnswer, FramingQuestion};
use siem_contracts::raw_object::{
    MAX_FRAMED_BYTES, RawObjectError, RawRecord, StoredObject, compress, decompress, path,
};
use siem_contracts::testing::UnverifiedFraming;
use siem_contracts::{Envelope, Id, RawObjectRef, SourceId};

use fixture_files::{contracts, matches_file};

fn golden(source: &str, file: &str) -> std::path::PathBuf {
    contracts().join("fixtures/golden").join(source).join(file)
}

fn envelopes(source: &str) -> Vec<Envelope> {
    let text = std::fs::read_to_string(golden(source, "envelopes.json")).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn records(source: &str) -> Vec<RawRecord> {
    let envelopes = envelopes(source).into_iter();
    envelopes
        .map(|envelope| RawRecord::from_envelope(envelope).unwrap())
        .collect()
}

async fn frame(records: Vec<RawRecord>) -> Vec<u8> {
    let question = FramingQuestion::Encode(records);
    match UnverifiedFraming.ask(&question).await.unwrap() {
        FramingAnswer::Encoded(framed) => framed,
        other => panic!("{other:?}"),
    }
}

fn reference(source: &str, stored: &StoredObject) -> RawObjectRef {
    let envelopes = envelopes(source);
    let source_id = SourceId::try_from(source).unwrap();
    let raw_object_id = Id::try_from(format!("{source}-raw-0")).unwrap();
    let written_at = &envelopes.last().unwrap().received_at;
    serde_json::from_value(json!({
        "schema_version": 1,
        "trace_id": envelopes[0].trace_id,
        "raw_object_id": raw_object_id,
        "path": path(&source_id, written_at, &raw_object_id),
        "source_id": source_id,
        "record_count": envelopes.len(),
        "sha256": stored.sha256,
    }))
    .unwrap()
}

#[tokio::test]
async fn golden_raw_objects_match_their_envelopes() {
    for source in ["cloudtrail", "google_workspace", "syslog"] {
        let framed = frame(records(source)).await;
        let stored = compress(&framed).unwrap();
        let mut reference = serde_json::to_string_pretty(&reference(source, &stored)).unwrap();
        reference.push('\n');

        matches_file(&golden(source, "raw_object.framed"), &framed);
        matches_file(&golden(source, "raw_object.zst"), &stored.bytes);
        matches_file(&golden(source, "raw_object_ref.json"), reference.as_bytes());
    }
}

#[tokio::test]
async fn a_stored_object_gives_back_every_envelope() {
    let stored = compress(&frame(records("syslog")).await).unwrap();
    let framed = decompress(&stored.bytes, &stored.sha256).unwrap();
    let answer = UnverifiedFraming
        .ask(&FramingQuestion::Decode(framed))
        .await;
    let Ok(FramingAnswer::Decoded(decoded)) = answer else {
        panic!("{answer:?}");
    };
    for (record, envelope) in decoded.iter().zip(envelopes("syslog")) {
        let header = record.envelope_header().unwrap();
        assert_eq!(header.record_id, envelope.record_id);
        assert_eq!(header.received_at, envelope.received_at);
    }
    assert_eq!(decoded, records("syslog"));
}

#[test]
fn a_changed_byte_does_not_match_the_digest() {
    let mut stored = compress(b"framed").unwrap();
    *stored.bytes.last_mut().unwrap() ^= 1;
    assert!(matches!(
        decompress(&stored.bytes, &stored.sha256),
        Err(RawObjectError::WrongDigest)
    ));
}

#[test]
fn an_object_that_expands_too_far_is_refused() {
    let zeros = vec![0; MAX_FRAMED_BYTES + 1];
    assert!(matches!(compress(&zeros), Err(RawObjectError::TooLarge)));

    let bytes = zstd::encode_all(&zeros[..], 1).unwrap();
    let sha256 = siem_contracts::identity::sha256(&bytes);
    assert!(matches!(
        decompress(&bytes, &sha256),
        Err(RawObjectError::TooLarge)
    ));
}

#[test]
fn a_body_under_inbox_must_be_loaded_first() {
    let mut envelope = envelopes("syslog").remove(0);
    envelope.body = serde_json::from_value(json!({"kind": "stored", "path": "inbox/a"})).unwrap();
    assert!(matches!(
        RawRecord::from_envelope(envelope.clone()),
        Err(RawObjectError::BodyNotLoaded(_))
    ));
    let record = RawRecord::with_body(envelope, b"large".to_vec()).unwrap();
    assert_eq!(record.body, b"large");
}

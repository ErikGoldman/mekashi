"""Checks fixtures against the schemas themselves, and against the raw input they came from.

The Rust tests check the event and signal IDs, because only Rust creates them.
"""

import base64
import hashlib
import json
import struct
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from contracts_tools.codegen import CONTRACTS, SCHEMAS, bundle_schemas
from jsonschema import Draft202012Validator

RECORDS = CONTRACTS / "fixtures" / "records"
GOLDEN = CONTRACTS / "fixtures" / "golden"
SOURCES = ["cloudtrail", "google_workspace", "syslog"]
BUNDLE = bundle_schemas(SCHEMAS)


def read(path: Path) -> Any:
    return json.loads(path.read_text())


def forbid_unknown_fields(schema: Any) -> Any:
    """Consumers ignore unknown fields, but in a fixture one is a typing mistake."""
    if isinstance(schema, list):
        return [forbid_unknown_fields(item) for item in schema]
    if not isinstance(schema, dict):
        return schema
    strict = {key: forbid_unknown_fields(value) for key, value in schema.items()}
    if schema.get("type") == "object":
        strict.setdefault("additionalProperties", False)
    return strict


def validator(name: str) -> Draft202012Validator:
    return Draft202012Validator(forbid_unknown_fields(BUNDLE) | {"$ref": f"#/$defs/{name}"})


def test_the_schemas_are_valid() -> None:
    Draft202012Validator.check_schema(BUNDLE)


def test_every_record_has_samples() -> None:
    records = {
        name
        for name, schema in BUNDLE["$defs"].items()
        if "schema_version" in schema.get("properties", {})
    }
    assert {path.stem for path in RECORDS.glob("*.json")} == records


@pytest.mark.parametrize("path", sorted(RECORDS.glob("*.json")), ids=lambda path: path.stem)
def test_samples_agree_with_the_schema(path: Path) -> None:
    samples = read(path)
    check = validator(path.stem)
    for value in samples["valid"]:
        check.validate(value)
    for sample in samples["invalid"]:
        assert not check.is_valid(sample["value"]), sample["why"]


@pytest.mark.parametrize("source", SOURCES)
@pytest.mark.parametrize(
    ("file_name", "record"),
    [
        ("envelopes.json", "Envelope"),
        ("events.json", "Event"),
        ("signals.json", "Signal"),
        ("signal_entities.json", "SignalEntity"),
    ],
)
def test_golden_files_agree_with_the_schema(source: str, file_name: str, record: str) -> None:
    values = read(GOLDEN / source / file_name)
    assert values
    for value in values:
        validator(record).validate(value)


@pytest.mark.parametrize("source", SOURCES)
def test_envelopes_hold_the_raw_input(source: str) -> None:
    raw = [path.read_bytes() for path in sorted((GOLDEN / source / "raw").iterdir())]
    envelopes = read(GOLDEN / source / "envelopes.json")
    assert [base64.b64decode(envelope["body"]["base64"]) for envelope in envelopes] == raw


@pytest.mark.parametrize("source", SOURCES)
def test_framed_objects_follow_the_written_format(source: str) -> None:
    """Reads the bytes as RAW_OBJECTS.md describes them, without the Rust code that wrote them."""
    framed = (GOLDEN / source / "raw_object.framed").read_bytes()
    magic, record_count = struct.unpack_from("<8sI", framed)
    position = 12
    parts = []
    for _ in range(record_count * 2):
        (length,) = struct.unpack_from("<I", framed, position)
        parts.append(framed[position + 4 : position + 4 + length])
        position += 4 + length

    envelopes = read(GOLDEN / source / "envelopes.json")
    assert magic == b"SIEMRAW1"
    assert position == len(framed)
    assert parts[1::2] == [
        base64.b64decode(envelope.pop("body")["base64"]) for envelope in envelopes
    ]
    assert [json.loads(header) for header in parts[0::2]] == envelopes


@pytest.mark.parametrize("source", SOURCES)
def test_raw_object_refs_describe_the_stored_file(source: str) -> None:
    ref = read(GOLDEN / source / "raw_object_ref.json")
    validator("RawObjectRef").validate(ref)
    stored = (GOLDEN / source / "raw_object.zst").read_bytes()
    assert ref["sha256"] == hashlib.sha256(stored).hexdigest()
    assert ref["record_count"] == len(read(GOLDEN / source / "envelopes.json"))
    assert {ref["raw_object_id"]} == {
        event["raw_object_id"] for event in read(GOLDEN / source / "events.json")
    }


@pytest.mark.parametrize("source", SOURCES)
def test_events_trace_to_records(source: str) -> None:
    envelopes = {e["record_id"]: e for e in read(GOLDEN / source / "envelopes.json")}
    events = read(GOLDEN / source / "events.json")
    assert {event["record_id"] for event in events} == envelopes.keys()
    for event in events:
        assert event["trace_id"] == envelopes[event["record_id"]]["trace_id"]
        assert event["ocsf"]["type_uid"] == (
            event["ocsf"]["class_uid"] * 100 + event["ocsf"]["activity_id"]
        )


@pytest.mark.parametrize("source", SOURCES)
def test_event_entities_come_from_the_group_fields(source: str) -> None:
    group_fields = read(GOLDEN / "group_fields.json")["group_fields"]
    for event in read(GOLDEN / source / "events.json"):
        expected = {
            (group["entity_type"], value.lower())
            for group in group_fields
            if (value := value_at(event["ocsf"], group["field"])) is not None
        }
        assert pairs(event["entities"]) == sorted(expected)


@pytest.mark.parametrize("source", SOURCES)
def test_signals_follow_from_their_rules_and_events(source: str) -> None:
    rules = {rule["rule_id"]: rule for rule in read(GOLDEN / "rules.json")}
    events = {event["event_id"]: event for event in read(GOLDEN / source / "events.json")}
    for signal in read(GOLDEN / source / "signals.json"):
        rule = rules[signal["rule_id"]]
        matched = [events[matched_id] for matched_id in signal["event_ids"]]
        start, end = signal["window"]["start"], signal["window"]["end"]

        for field in ("rule_version", "source_id", "severity", "mandatory_alert"):
            assert signal[field] == rule[field]
        assert unix_seconds(end) - unix_seconds(start) == rule["window_seconds"]
        assert unix_seconds(start) % rule["window_seconds"] == 0
        assert all(start <= event["event_time"] < end for event in matched)
        assert signal["event_time"] == max(event["event_time"] for event in matched)
        assert pairs(signal["entities"]) == sorted(
            {pair for event in matched for pair in pairs(event["entities"])}
        )


def test_every_golden_rule_has_a_signal() -> None:
    signals = [signal for source in SOURCES for signal in read(GOLDEN / source / "signals.json")]
    assert {signal["rule_id"] for signal in signals} == {
        rule["rule_id"] for rule in read(GOLDEN / "rules.json")
    }


@pytest.mark.parametrize("source", SOURCES)
def test_signal_entities_have_one_row_per_entity(source: str) -> None:
    rows = read(GOLDEN / source / "signal_entities.json")
    assert [(row["signal_id"], row["entity_type"], row["entity_value"]) for row in rows] == [
        (signal["signal_id"], *pair)
        for signal in read(GOLDEN / source / "signals.json")
        for pair in pairs(signal["entities"])
    ]


def test_one_golden_signal_has_three_entities() -> None:
    """The storage handoff is accepted with this signal."""
    assert len(read(GOLDEN / "syslog" / "signal_entities.json")) == 3


def unix_seconds(timestamp: str) -> float:
    return datetime.fromisoformat(timestamp).timestamp()


def pairs(entities: list[dict[str, str]]) -> list[tuple[str, str]]:
    return [(entity["type"], entity["value"]) for entity in entities]


def value_at(fields: dict[str, Any], dotted_path: str) -> str | None:
    value: Any = fields
    for part in dotted_path.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    assert value is None or isinstance(value, str)
    return value

import pytest
from pydantic import ValidationError
from sample_service import answer
from siem_contracts.generated import BatchCommitted, FinishedFile, ParsedBatch

BATCH = ParsedBatch(
    schema_version=1,
    trace_id="0" * 32,
    raw_object_id="raw-1",
    source_id="syslog",
    newest_received_at="2026-01-15T10:00:00.000Z",
    raw_object_path="raw/syslog/1",
    table_part=0,
    record_states="p",
    parser_id="syslog-parser",
    promotion_seq=1,
    event_files=[FinishedFile(path="tables/siem/events/data/raw-1.parquet", bytes=900)],
    failure_files=[],
    event_count=7,
    failure_count=0,
)


def test_the_answer_names_the_committed_object() -> None:
    committed = BatchCommitted.from_json(answer(BATCH.to_json(), snapshot_id="42"))
    assert committed.raw_object_id == "raw-1"
    assert committed.snapshot_id == "42"
    assert not committed.is_replay


def test_a_malformed_request_is_rejected() -> None:
    with pytest.raises(ValidationError):
        answer("{}", snapshot_id="42")

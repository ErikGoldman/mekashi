"""An example of a Python worker built on the contracts.

A Rust service sends it a ParsedBatch as JSON. It answers with a BatchCommitted.
"""

from siem_contracts.generated import BatchCommitted, ParsedBatch, TableName


def answer(request: str, snapshot_id: str) -> str:
    batch = ParsedBatch.from_json(request)
    return BatchCommitted(
        schema_version=batch.schema_version,
        trace_id=batch.trace_id,
        table=TableName.events,
        table_part=batch.table_part,
        source_id=batch.source_id,
        newest_received_at=batch.newest_received_at,
        raw_object_id=batch.raw_object_id,
        snapshot_id=snapshot_id,
        event_files=batch.event_files,
        is_replay=batch.is_replay or False,
    ).to_json()

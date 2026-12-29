"""Atomic commits. Each snapshot records the items it contains, so a retry can see what landed."""

import json
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import Any

import pyarrow as pa
import pyarrow.fs as pafs
import pyarrow.parquet as pq
from pyiceberg.catalog import Catalog
from pyiceberg.exceptions import CommitFailedException
from pyiceberg.expressions import BooleanExpression, In
from pyiceberg.table import Table
from pyiceberg.table.snapshots import Snapshot

from storage_worker import tables

ITEMS = "siem.items"


class Conflict(Exception):
    """The table changed since the caller looked at it."""


class HistoryGone(Exception):
    """The snapshot that the caller saw last is no longer in the table's history."""


@dataclass(frozen=True)
class CommitRequest:
    table: str
    base: str | None
    """The snapshot that the caller's decision is based on. None is an empty table."""
    files: Sequence[dict[str, Any]]
    """Each has a `path` and its `row_count`."""
    rows: Sequence[dict[str, Any]]
    replaced_raw_objects: Sequence[str]
    items: Sequence[dict[str, Any]]


def commit(catalog: Catalog, blobs: pafs.FileSystem, request: CommitRequest) -> str:
    """Returns the new snapshot. All of the request becomes visible at once, or nothing."""
    table = tables.load_or_create(catalog, request.table)
    tables.refuse_retries(table)
    if _head(table) != request.base:
        raise Conflict(f"{request.table} is at snapshot {_head(table)}, not {request.base}")
    schema = table.schema().as_arrow()
    added = pa.concat_tables(
        [
            pa.Table.from_pylist([_to_row(row, schema) for row in request.rows], schema=schema),
            *(_read(blobs, file, schema) for file in request.files),
        ]
    )
    try:
        with table.transaction() as transaction:
            if request.replaced_raw_objects:
                transaction.delete(_belongs_to(request.replaced_raw_objects))
            # Makes a snapshot even without rows, so the items are recorded in any case.
            transaction.append(added, {ITEMS: json.dumps(request.items)})
    except CommitFailedException as error:
        raise Conflict(str(error)) from error
    head = _head(table)
    assert head is not None
    return head


def _belongs_to(raw_object_ids: Sequence[str]) -> BooleanExpression:
    return In(term="raw_object_id", literals=tuple(raw_object_ids))


def commits_after(catalog: Catalog, name: str, snapshot_id: str | None) -> dict[str, Any]:
    """The items of every later snapshot, oldest first."""
    table = tables.load_or_create(catalog, name)
    commits = [
        {"snapshot_id": str(snapshot.snapshot_id), "items": items}
        for snapshot in _newest_first(table, until=snapshot_id)
        if (items := _items(snapshot))
    ]
    return {"head": _head(table), "commits": commits[::-1]}


def _newest_first(table: Table, until: str | None) -> Iterator[Snapshot]:
    snapshot = table.current_snapshot()
    while snapshot is not None and str(snapshot.snapshot_id) != until:
        yield snapshot
        parent = snapshot.parent_snapshot_id
        snapshot = None if parent is None else table.snapshot_by_id(parent)
        if snapshot is None and (parent is not None or until is not None):
            raise HistoryGone(f"snapshot {until or parent} is gone")
    if snapshot is None and until is not None:
        raise HistoryGone(f"snapshot {until} is gone")


def _items(snapshot: Snapshot) -> Any:
    summary = snapshot.summary
    text = None if summary is None else summary.additional_properties.get(ITEMS)
    return [] if text is None else json.loads(text)


def _head(table: Table) -> str | None:
    snapshot = table.current_snapshot()
    return None if snapshot is None else str(snapshot.snapshot_id)


def _read(blobs: pafs.FileSystem, file: dict[str, Any], schema: pa.Schema) -> pa.Table:
    rows = pq.read_table(file["path"], filesystem=blobs).select(schema.names).cast(schema)
    if rows.num_rows != file["row_count"]:
        raise ValueError(f"{file['path']} has {rows.num_rows} rows, not {file['row_count']}")
    return rows


def _to_row(record: dict[str, Any], schema: pa.Schema) -> dict[str, Any]:
    """A table has the two ends of a window as columns, and real times instead of texts."""
    row = dict(record)
    if window := row.pop("window", None):
        row |= {"window_start": window["start"], "window_end": window["end"]}
    for field in schema:
        if pa.types.is_timestamp(field.type):
            row[field.name] = pa.scalar(row[field.name]).cast(field.type).as_py()
    return row

"""Makes one file of many small ones, because every commit adds at least one file to each day.

A merge writes the very rows that it read. `core/file_merging` proves that nobody can notice,
and shows why it must keep even the copies that `events_current` hides: the other copy can go away
when its raw file is read again.
"""

from itertools import groupby

import pyarrow as pa
import pyarrow.parquet as pq
from pyiceberg.catalog import Catalog
from pyiceberg.exceptions import CommitFailedException
from pyiceberg.io.pyarrow import _dataframe_to_data_files
from pyiceberg.manifest import DataFile
from pyiceberg.table import Table

from storage_worker import tables

SMALL_BYTES = 32_000_000
MIN_FILES = 10
"""Fewer are not worth it. A row is written again each time that its file is merged."""
MAX_MERGED_BYTES = 64_000_000
"""All rows of a merge are in memory at once."""


def merge_small_files(catalog: Catalog) -> dict[str, int]:
    """Merges files of one day in each table, so it must be called again and again."""
    merged = 0
    for name in tables.DEFINITIONS:
        table = tables.find(catalog, name)
        if table is not None:
            merged += merge_in(table)
    return {"merged": merged}


def merge_in(table: Table) -> int:
    """How many files it replaced. Changes nothing if somebody else committed meanwhile."""
    files = _worth_merging(tables.files_of(table))
    if not files:
        return 0
    tables.refuse_retries(table)
    rows = _read(table, files)
    try:
        with (
            table.transaction() as transaction,
            transaction.update_snapshot().overwrite() as change,
        ):
            for file in files:
                change.delete_data_file(file)
            for file in _dataframe_to_data_files(table.metadata, rows, table.io):
                change.append_data_file(file)
    except CommitFailedException:
        return 0
    return len(files)


def _worth_merging(files: list[DataFile]) -> list[DataFile]:
    """Small files of one partition, or none."""
    small = [file for file in files if file.file_size_in_bytes < SMALL_BYTES]
    for _, same_day in groupby(sorted(small, key=_day), key=_day):
        chosen = _that_fit(sorted(same_day, key=lambda file: file.file_size_in_bytes))
        if len(chosen) >= MIN_FILES:
            return chosen
    return []


def _day(file: DataFile) -> str:
    return repr(file.partition)


def _that_fit(files: list[DataFile]) -> list[DataFile]:
    chosen, size = [], 0
    for file in files:
        size += file.file_size_in_bytes
        if size > MAX_MERGED_BYTES:
            break
        chosen.append(file)
    return chosen


def _read(table: Table, files: list[DataFile]) -> pa.Table:
    schema = table.schema().as_arrow()
    parts = [pq.read_table(tables.path_of(file)).select(schema.names) for file in files]
    rows = pa.concat_tables([part.cast(schema) for part in parts])
    assert rows.num_rows == sum(file.record_count for file in files), "a merge would lose rows"
    return rows

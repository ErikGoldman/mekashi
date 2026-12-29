"""Read-only DuckDB queries over the current snapshots."""

import json
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from typing import Any

import duckdb
import pyarrow as pa
from pyiceberg.catalog import Catalog

from storage_worker import tables

# A record can be in two raw objects, and its events have the same IDs in both. Every query reads
# events through this view, so nobody can forget to leave the second copies out.
_EVENTS_CURRENT = """
CREATE VIEW events_current AS
SELECT * EXCLUDE (copy_number) FROM (
    SELECT *, row_number() OVER (
        PARTITION BY event_id ORDER BY promotion_seq DESC, raw_object_id
    ) AS copy_number
    FROM stored_events
) WHERE copy_number = 1
"""

MEMORY_LIMIT = "2GB"


class InvalidQuery(Exception):
    """The statement is not one that a caller may run."""


def run(catalog: Catalog, sql: str, max_rows: int) -> dict[str, Any]:
    with _connection(catalog) as connection:
        try:
            statements = connection.extract_statements(sql)
        except duckdb.Error as error:
            raise InvalidQuery(str(error)) from error
        if len(statements) != 1 or statements[0].type != duckdb.StatementType.SELECT:
            raise InvalidQuery("only one SELECT statement is allowed")
        try:
            result = connection.sql(sql).to_arrow_table()
        except duckdb.Error as error:
            raise InvalidQuery(str(error)) from error
        if result.num_rows > max_rows:
            raise InvalidQuery(f"the result has more than {max_rows} rows, so add a LIMIT")
        rows = [list(row.values()) for row in _unique_names(result).to_pylist()]
        columns = list(result.column_names)
        return {"columns": columns, "rows": json.loads(json.dumps(rows, default=_to_json))}


def scanned_bytes(catalog: Catalog) -> int:
    """The most that a query can read: every file of every table."""
    return sum(size for name in tables.DEFINITIONS for _, size in _files(catalog, name))


@contextmanager
def _connection(catalog: Catalog) -> Iterator[duckdb.DuckDBPyConnection]:
    with duckdb.connect() as connection:
        connection.execute("SET TimeZone = 'UTC'")
        connection.execute(f"SET memory_limit = '{MEMORY_LIMIT}'")
        paths: list[str] = []
        for name in tables.DEFINITIONS:
            files = [path for path, _ in _files(catalog, name)]
            view = "stored_events" if name == "events" else name
            _create_view(connection, view, files, tables.arrow_schema(name))
            paths += files
        connection.execute(_EVENTS_CURRENT)
        # The statement can come from a model that read hostile logs, so it may reach only these.
        connection.execute("SET allowed_paths = ?", [paths])
        connection.execute("SET enable_external_access = false")
        connection.execute("SET lock_configuration = true")
        yield connection


def _create_view(
    connection: duckdb.DuckDBPyConnection, view: str, files: list[str], schema: pa.Schema
) -> None:
    if files:
        columns = ", ".join(f'"{name}"' for name in schema.names)
        listed = ", ".join("'" + path.replace("'", "''") + "'" for path in files)
        connection.execute(
            f"CREATE VIEW {view} AS SELECT {columns} "
            f"FROM read_parquet([{listed}], union_by_name=true)"
        )
    else:
        connection.from_arrow(schema.empty_table()).create(view)


def _files(catalog: Catalog, name: str) -> list[tuple[str, int]]:
    """Commits replace whole files, so there are no separate deletions to apply."""
    table = tables.find(catalog, name)
    if table is None:
        return []
    files = []
    for task in table.scan().plan_files():
        assert not task.delete_files, "a file with separate deletions needs another reader"
        path = task.file.file_path.removeprefix("file://")
        files.append((path, task.file.file_size_in_bytes))
    return files


def _unique_names(result: pa.Table) -> pa.Table:
    """Columns can share a name, which a dict cannot."""
    return result.rename_columns([str(index) for index in range(result.num_columns)])


def _to_json(value: object) -> str:
    if isinstance(value, datetime):
        return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return str(value)

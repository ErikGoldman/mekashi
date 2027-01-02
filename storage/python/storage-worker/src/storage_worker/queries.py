"""Read-only DuckDB queries over the current snapshots."""

import json
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import duckdb
import pyarrow as pa

from storage_worker.connection import Place, connect
from storage_worker.sql import has_one_of, parquet, quoted


def _newest_copies(rows: str) -> str:
    """A record can be in two raw objects, or twice in one. Its events have the same IDs then."""
    return f"""
        SELECT * EXCLUDE (copy_number) FROM (
            SELECT *, row_number() OVER (
                PARTITION BY event_id ORDER BY promotion_seq DESC, raw_object_id
            ) AS copy_number
            FROM {rows}
        ) WHERE copy_number = 1
    """


# Every query reads events through one of these, so nobody can forget to leave the other copies out.
# `events_read` has the events of whole days. The copies are compared there, because the newest one
# can be on the same day and not in the window.
# To compare the copies of all events would take more memory than there is for a large table. So the
# view first looks for the few events that have any, by a short number that two events may share.
# The macro is faster for a query that can name its events.
def _views(is_in_window: str) -> list[str]:
    copied = "SELECT hash(event_id) FROM events_read GROUP BY ALL HAVING count(*) > 1"
    return [
        f"CREATE VIEW stored_events AS SELECT * FROM events_read WHERE {is_in_window}",
        f"""
        CREATE VIEW events_current AS
        WITH copied AS ({copied})
        SELECT * FROM events_read WHERE hash(event_id) NOT IN (FROM copied) AND {is_in_window}
        UNION ALL
        SELECT * FROM ({_newest_copies("events_read WHERE hash(event_id) IN (FROM copied)")})
        WHERE {is_in_window}
        """,
        f"""
        CREATE MACRO current_events(event_ids) AS TABLE
        SELECT * FROM (
            {_newest_copies("events_read WHERE event_id IN (SELECT unnest(event_ids))")}
        ) WHERE {is_in_window}
        """,
    ]


# `core/search_by_day` has the same rule. Copies that are alike share a rank, so that neither of two
# current ones is outdated.
_CHANGED_COPIES = """
WITH copied AS (SELECT hash(event_id) FROM events_read GROUP BY ALL HAVING count(*) > 1),
ranked AS (
    SELECT event_id, {raw_object_id: raw_object_id, promotion_seq: promotion_seq} AS copy,
        rank() OVER (PARTITION BY event_id ORDER BY promotion_seq DESC, raw_object_id) AS place,
        min(event_time::DATE) OVER (PARTITION BY event_id) AS first_day,
        max(event_time::DATE) OVER (PARTITION BY event_id) AS last_day
    FROM events_read WHERE hash(event_id) IN (FROM copied)
),
outdated AS (
    SELECT event_id, list(DISTINCT copy ORDER BY copy) AS copies
    FROM ranked WHERE place > 1 AND first_day <> last_day GROUP BY event_id
),
listed AS (
    SELECT event_id, list({raw_object_id: raw_object_id, promotion_seq: promotion_seq}
        ORDER BY raw_object_id, promotion_seq) AS copies
    FROM outdated_copies GROUP BY event_id
)
SELECT event_id, coalesce(outdated.copies, []) AS copies
FROM outdated FULL JOIN listed USING (event_id)
WHERE outdated.copies IS DISTINCT FROM listed.copies
ORDER BY event_id LIMIT ?
"""

# The system sends logs to itself to see how long they take. See `test_log.rs` in `contracts/`.
# Every query leaves them out here, so they are in no search, no count and no report.
_TEST_SOURCE = "mekashi_test"

MEMORY_LIMIT = "2GB"
# Each thread keeps a block of a file in memory. More threads were not faster.
THREADS = 8


class InvalidQuery(Exception):
    """The statement is not one that a caller may run."""


@dataclass(frozen=True)
class Table:
    name: str
    columns: Sequence[tuple[str, str]]
    """The names and the types."""
    files: Sequence[str]


@dataclass(frozen=True)
class Wanted:
    """Which events a query sees."""

    having: Sequence[dict[str, str]] = ()
    """With at least one of these values. Empty for all."""
    window: dict[str, str] | None = None
    """The start, and the end that does not belong to it."""

    def is_in_window(self) -> str:
        if self.window is None:
            return "true"
        start, end = (quoted(self.window[side]) for side in ("start", "end"))
        return f"(event_time >= {start}::TIMESTAMPTZ AND event_time < {end}::TIMESTAMPTZ)"

    def is_read(self) -> str:
        conditions = []
        if self.having:
            conditions.append(has_one_of(self.having))
        if self.window is not None:
            conditions.append(
                "(event_id, raw_object_id, promotion_seq) NOT IN "
                "(SELECT (event_id, raw_object_id, promotion_seq) FROM outdated_copies)"
            )
        return " AND ".join(conditions) or "true"


def run(
    place: Place,
    *,
    sql: str,
    max_rows: int,
    wanted: Wanted,
    tables: Sequence[Table],
) -> dict[str, Any]:
    """The statement sees only the wanted events."""
    with _connection(place, wanted, tables) as connection:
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


def outdated_copies(
    place: Place, *, max_events: int, tables: Sequence[Table]
) -> list[tuple[str, list[dict[str, Any]]]]:
    """All outdated copies of the events for which the table of these says something else."""
    with _connection(place, Wanted(), tables) as connection:
        return connection.execute(_CHANGED_COPIES, [max_events]).fetchall()


@contextmanager
def _connection(
    place: Place, wanted: Wanted, tables: Sequence[Table]
) -> Iterator[duckdb.DuckDBPyConnection]:
    with connect(place) as connection:
        connection.execute("SET TimeZone = 'UTC'")
        connection.execute(f"SET memory_limit = '{MEMORY_LIMIT}'")
        connection.execute(f"SET threads = {THREADS}")
        for table in tables:
            if table.name != "events":
                _create_view(connection, table.name, table)
        # After the others, because it uses the list of outdated copies.
        [events] = (table for table in tables if table.name == "events")
        _create_view(connection, "events_read", events, wanted.is_read())
        for view in _views(wanted.is_in_window()):
            connection.execute(view)
        # The statement can come from a model that read hostile logs, so it may reach only these.
        paths = [path for table in tables for path in table.files]
        connection.execute("SET allowed_paths = ?", [paths])
        connection.execute("SET enable_external_access = false")
        connection.execute("SET lock_configuration = true")
        yield connection


def _create_view(
    connection: duckdb.DuckDBPyConnection, view: str, table: Table, condition: str = "true"
) -> None:
    if table.files:
        names = [name for name, _ in table.columns]
        if "source_id" in names:
            condition += f" AND source_id IS DISTINCT FROM {quoted(_TEST_SOURCE)}"
        columns = ", ".join(f'"{name}"' for name in names)
        rows = f"SELECT {columns} FROM {parquet(table.files)} WHERE {condition}"
    else:
        columns = ", ".join(f'NULL::{type_} AS "{name}"' for name, type_ in table.columns)
        rows = f"SELECT {columns} WHERE false"
    connection.execute(f"CREATE VIEW {view} AS {rows}")


def _unique_names(result: pa.Table) -> pa.Table:
    """Columns can share a name, which a dict cannot."""
    return result.rename_columns([str(index) for index in range(result.num_columns)])


def _to_json(value: object) -> str:
    if isinstance(value, datetime):
        return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return str(value)

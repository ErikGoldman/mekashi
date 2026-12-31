"""The program that runs DuckDB. The tests of `storage/crates/storage` run it with real tables."""

import json
from pathlib import Path
from random import Random
from typing import Any

import duckdb
import pyarrow as pa
import pyarrow.fs as pafs
import pyarrow.parquet as pq
import pytest
from storage_worker import main, queries
from storage_worker.connection import Place

_TEXT = "VARCHAR"
_EVENT_COLUMNS = {
    "event_id": _TEXT,
    "raw_object_id": _TEXT,
    "promotion_seq": "BIGINT",
    "event_time": "TIMESTAMP WITH TIME ZONE",
    "ocsf": _TEXT,
    "indexed_values": 'STRUCT("type" VARCHAR, "value" VARCHAR)[]',
}
_COPY_COLUMNS = {"event_id": _TEXT, "raw_object_id": _TEXT, "promotion_seq": "BIGINT"}
_STAT_COLUMNS = {"stage": _TEXT, "window_start": "TIMESTAMP WITH TIME ZONE"}
_VALUE = pa.struct([("type", pa.string()), ("value", pa.string())])
_SCHEMA = pa.schema(
    [
        ("event_id", pa.string()),
        ("raw_object_id", pa.string()),
        ("promotion_seq", pa.int64()),
        ("event_time", pa.timestamp("us", "UTC")),
        ("ocsf", pa.string()),
        ("indexed_values", pa.list_(_VALUE)),
    ]
)


class Events:
    """Some files of events, in a folder or in a bucket."""

    def __init__(self, place: Place, filesystem: pafs.FileSystem, root: str) -> None:
        self.place = place
        self._filesystem = filesystem
        self._root = root
        self._written = 0
        self.files: list[str] = []

    def add(self, raw_object: str, event_ids: list[str], seq: int = 1, ips: str = "a") -> None:
        rows = [
            {
                "event_id": event_id,
                "raw_object_id": raw_object,
                "promotion_seq": seq,
                "event_time": 1_768_435_200_000_000,
                "ocsf": '{"a": 1}',
                "indexed_values": [{"type": "ip", "value": ip} for ip in ips.split()],
            }
            for event_id in event_ids
        ]
        self.files.append(self._write(pa.Table.from_pylist(rows, _SCHEMA)))

    def add_index(self, ips: dict[str, list[str]]) -> str:
        """`ips` has the addresses in each file. Returns the path of the new file."""
        rows = [
            {"data_file": file, "indexed_values": [{"type": "ip", "value": ip} for ip in found]}
            for file, found in ips.items()
        ]
        schema = pa.schema([("data_file", pa.string()), ("indexed_values", pa.list_(_VALUE))])
        return self._write(pa.Table.from_pylist(rows, schema))

    def _write(self, rows: pa.Table) -> str:
        self._written += 1
        path = f"{self._root}/{self._written}.parquet"
        pq.write_table(rows, path, filesystem=self._filesystem)
        return f"s3://{path}" if self.place == "aws" else path

    def ask(self, operation: str, **request: Any) -> Any:
        return main.reply(self.place, json.dumps({"operation": operation, **request}))

    def query(self, sql: str, having: Any = None, window: Any = None) -> Any:
        tables = [
            {"name": "events", "columns": list(_EVENT_COLUMNS.items()), "files": self.files},
            {"name": "outdated_copies", "columns": list(_COPY_COLUMNS.items()), "files": []},
            {"name": "stage_stats", "columns": list(_STAT_COLUMNS.items()), "files": []},
        ]
        wanted = {"having": having or [], "window": window}
        reply = self.ask("query", sql=sql, max_rows=100, wanted=wanted, tables=tables)
        return reply.get("answer", {}).get("rows", reply)


@pytest.fixture(params=["local", "aws"])
def events(request: pytest.FixtureRequest, tmp_path: Path) -> Events:
    if request.param == "local":
        return local_events(tmp_path)
    bucket = request.getfixturevalue("aws_bucket")
    address = request.getfixturevalue("aws")
    return Events("aws", pafs.S3FileSystem(endpoint_override=address), bucket)


def local_events(folder: Path) -> Events:
    return Events("local", pafs.LocalFileSystem(), str(folder))


COUNT = "SELECT count(*) FROM events_current"


def test_tables_without_files_have_their_columns(events: Events) -> None:
    assert events.query(COUNT) == [[0]]
    assert events.query("SELECT stage, year(window_start) FROM stage_stats") == []


def test_the_view_hides_a_second_copy(events: Events) -> None:
    events.add("raw-a", ["1", "2"])
    events.add("raw-b", ["1"], seq=2)
    current = "SELECT event_id, promotion_seq FROM events_current"
    assert events.query(f"{current} ORDER BY event_id") == [["1", 2], ["2", 1]]
    assert events.query(f"{current} WHERE raw_object_id = 'raw-a'") == [["2", 1]]


def test_naming_the_events_first_gives_what_the_view_gives(tmp_path: Path) -> None:
    events = local_events(tmp_path)
    random = Random(1)
    for number in range(12):
        # Few IDs, so that most are in several files, and some twice in one.
        event_ids = [str(random.randrange(20)) for _ in range(8)]
        events.add(f"raw-{number}", event_ids, seq=random.randrange(3))
    columns = "event_id, promotion_seq, raw_object_id"
    for condition in ("raw_object_id = 'raw-3'", "promotion_seq = 0", "false"):
        named = f"SELECT event_id FROM stored_events WHERE {condition}"
        view = f"SELECT {columns} FROM events_current WHERE event_id IN ({named}) ORDER BY ALL"
        listed = named.replace("event_id", "list(event_id)", 1)
        macro = f"SELECT {columns} FROM current_events(({listed})) ORDER BY ALL"
        assert events.query(macro) == events.query(view)
    assert len(events.query(f"SELECT {columns} FROM current_events(['1', '2', 'nobody'])")) == 2


def test_a_question_about_a_large_table_fits_into_little_memory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    events = local_events(tmp_path)
    rows = 600_000
    events.add("raw", ["x"])
    [small] = events.files
    # Texts that do not compress, as in real logs, and groups as small as those that Storage writes.
    noise = ", ".join(f"md5(i || '-{part}')" for part in range(12))
    duckdb.execute(f"""
        COPY (
            SELECT small.* REPLACE (sha256(i::VARCHAR) AS event_id, concat({noise}) AS ocsf)
            FROM read_parquet('{small}') small, range({rows}) numbers(i)
        ) TO '{small}2' (FORMAT parquet, COMPRESSION zstd, ROW_GROUP_SIZE 20000)
    """)
    events.files = [f"{small}2"]
    monkeypatch.setattr(queries, "MEMORY_LIMIT", "300MB")
    longest = "SELECT count(ocsf), max(length(ocsf)) FROM"
    named = "(SELECT list(event_id) FROM stored_events WHERE event_id < '0001')"
    [few] = events.query(f"{longest} current_events({named})")
    assert 0 < few[0] < 200
    assert events.query(f"{longest} events_current") == [[rows, 384]]


@pytest.mark.parametrize(
    "sql",
    [
        "DROP VIEW stage_stats",
        "SELECT 1; SELECT 2",
        "COPY (SELECT 1) TO '/tmp/out.csv'",
        "SELECT * FROM read_text('/etc/passwd')",
        "SELECT * FROM read_csv('/etc/passwd')",
        "SELECT * FROM '/etc/passwd'",
        "SELECT * FROM glob('/etc/*')",
        "SELECT * FROM read_parquet('s3://siem-test/a')",
        "SELECT * FROM glob('s3://siem-test/**')",
        "ATTACH '/tmp/other.db'",
        "SET enable_external_access = true",
        "SELECT no_such_column FROM events_current",
        "not sql",
        "SELECT * FROM range(1000)",
    ],
)
def test_a_query_can_only_read_the_tables(events: Events, sql: str) -> None:
    events.add("raw-a", ["1"])
    reply = events.query(sql)
    assert reply["error"]["kind"] == "permanent"


def test_a_query_about_values_sees_only_their_events(events: Events) -> None:
    events.add("raw-a", ["1", "2"], ips="a it's")
    events.add("raw-b", ["3"], ips="b")
    for view in ("events_current", "stored_events"):
        count = f"SELECT count(*) FROM {view}"
        assert events.query(count) == [[3]]
        quoted, other = {"type": "ip", "value": "it's"}, {"type": "ip", "value": "b"}
        assert events.query(count, [quoted]) == [[2]]
        assert events.query(count, [quoted, other]) == [[3]]
        assert events.query(count, [{"type": "user", "value": "a"}]) == [[0]]


def test_a_window_has_its_start_and_not_its_end(events: Events) -> None:
    events.add("raw-a", ["1"])
    time, later = "2026-01-15T00:00:00.000Z", "2026-01-15T00:00:00.001Z"
    earlier = "2026-01-14T23:59:59.999Z"
    listed = "SELECT count(*) FROM current_events(['1'])"
    for sql in (COUNT, "SELECT count(*) FROM stored_events", listed):
        assert events.query(sql, window={"start": time, "end": later}) == [[1]]
        assert events.query(sql, window={"start": earlier, "end": time}) == [[0]]


def test_the_index_knows_which_files_have_a_value(events: Events) -> None:
    index = [events.add_index({"a": ["b", "it's"], "c": []}), events.add_index({"d": ["b"]})]
    for ip, known in {
        "it's": [("a", True), ("c", False), ("d", False)],
        "it": [("a", False), ("c", False), ("d", False)],
        "b": [("a", True), ("c", False), ("d", True)],
    }.items():
        values = [{"type": "ip", "value": ip}, {"type": "ip", "value": "nobody"}]
        answer = events.ask("look_up", values=values, index=index)["answer"]
        assert sorted(answer) == known


def test_an_unknown_request_is_an_error() -> None:
    reply = main.reply("local", '{"operation": "commit"}')
    assert reply["error"]["kind"] == "permanent"

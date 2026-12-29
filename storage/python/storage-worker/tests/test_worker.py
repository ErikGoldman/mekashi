import json
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.fs as pafs
import pyarrow.parquet as pq
import pytest
from pyiceberg.catalog import Catalog
from storage_worker import main, tables


class Worker:
    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.catalog: Catalog = tables.open_local_catalog(folder / "iceberg")
        (folder / "blobs").mkdir(exist_ok=True)
        self.blobs = pafs.SubTreeFileSystem(str(folder / "blobs"), pafs.LocalFileSystem())

    def ask(self, operation: str, **request: Any) -> Any:
        line = json.dumps({"operation": operation, **request})
        return main.reply(self.catalog, self.blobs, line)

    def head(self, table: str = "events") -> str | None:
        head: str | None = self.ask("commits_after", table=table, snapshot_id=None)["answer"][
            "head"
        ]
        return head

    def commit(self, table: str = "events", **request: Any) -> Any:
        empty: dict[str, Any] = {"files": [], "rows": [], "replaced_raw_objects": [], "items": []}
        return self.ask("commit", table=table, **{"base": self.head(table), **empty, **request})

    def query(self, sql: str) -> Any:
        reply = self.ask("query", sql=sql, max_rows=100)
        return reply.get("answer", {}).get("rows", reply)

    def stage(self, name: str, raw_object: str, event_ids: list[str], seq: int = 1) -> Any:
        rows = [
            {
                "schema_version": 1,
                "trace_id": "t",
                "event_id": event_id,
                "record_id": "r",
                "position": 0,
                "raw_object_id": raw_object,
                "source_id": "syslog",
                "parser_id": "p",
                "promotion_seq": seq,
                "event_time": 1_768_435_200_000 + 86_400_000 * index,
                "ocsf": '{"a": 1}',
                "unmapped": "{}",
                "entities": [{"type": "ip", "value": "10.0.0.1"}],
            }
            for index, event_id in enumerate(event_ids)
        ]
        schema = tables.arrow_schema("events")
        time = schema.get_field_index("event_time")
        schema = schema.set(time, pa.field("event_time", pa.timestamp("ms", "UTC"), nullable=False))
        pq.write_table(pa.Table.from_pylist(rows, schema=schema), self.folder / "blobs" / name)
        return {"path": name, "row_count": len(event_ids)}


@pytest.fixture
def worker(tmp_path: Path) -> Worker:
    return Worker(tmp_path)


COUNT = "SELECT count(*) FROM events_current"


def test_a_commit_is_visible_and_records_its_items(worker: Worker) -> None:
    file = worker.stage("a", "raw-a", ["1", "2"])
    first = worker.commit(files=[file], items=[{"key": "a"}])["answer"]
    assert worker.query(COUNT) == [[2]]

    second = worker.commit(files=[worker.stage("b", "raw-b", ["3"])], items=[{"key": "b"}])
    later = worker.ask("commits_after", table="events", snapshot_id=first)["answer"]
    assert later["commits"] == [{"snapshot_id": second["answer"], "items": [{"key": "b"}]}]
    assert later["head"] == second["answer"]


def test_a_batch_without_rows_is_recorded_too(worker: Worker) -> None:
    worker.commit(files=[worker.stage("a", "raw-a", [])], items=[{"key": "a"}])
    commits = worker.ask("commits_after", table="events", snapshot_id=None)["answer"]["commits"]
    assert [commit["items"] for commit in commits] == [[{"key": "a"}]]
    assert worker.query(COUNT) == [[0]]


def test_a_replacement_removes_only_its_raw_object(worker: Worker) -> None:
    files = [worker.stage("a", "raw-a", ["1", "2"]), worker.stage("b", "raw-b", ["3"])]
    worker.commit(files=files)
    newer = worker.stage("a2", "raw-a", ["1"], seq=2)
    worker.commit(files=[newer], replaced_raw_objects=["raw-a"])
    rows = worker.query("SELECT event_id, promotion_seq FROM events_current ORDER BY event_id")
    assert rows == [["1", 2], ["3", 1]]


def test_a_commit_on_an_old_snapshot_changes_nothing(worker: Worker) -> None:
    base = worker.head()
    file = worker.stage("a", "raw-a", ["1"])
    worker.commit(files=[file])
    reply = worker.commit(files=[file], base=base)
    assert reply["error"]["kind"] == "conflict"
    assert worker.query(COUNT) == [[1]]


def test_two_workers_cannot_commit_on_the_same_snapshot(
    worker: Worker, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The other worker commits after this one looked at the table and before it writes."""
    other = Worker(worker.folder)
    files = [worker.stage("a", "raw-a", ["1"]), worker.stage("b", "raw-b", ["2"])]
    load = tables.load_or_create

    def load_and_lose_the_race(catalog: Catalog, name: str) -> Any:
        table = load(catalog, name)
        monkeypatch.setattr(tables, "load_or_create", load)
        assert "answer" in other.commit(files=[files[1]])
        return table

    base = worker.head()
    monkeypatch.setattr(tables, "load_or_create", load_and_lose_the_race)
    reply = worker.commit(files=[files[0]], base=base)
    assert reply["error"]["kind"] == "conflict"
    assert worker.query("SELECT event_id FROM events_current") == [["2"]]


def test_an_unknown_snapshot_is_an_error_and_not_an_empty_answer(worker: Worker) -> None:
    worker.commit(files=[worker.stage("a", "raw-a", ["1"])])
    reply = worker.ask("commits_after", table="events", snapshot_id="17")
    assert reply["error"]["kind"] == "permanent"


def test_a_missing_file_commits_nothing(worker: Worker) -> None:
    file = worker.stage("a", "raw-a", ["1"])
    reply = worker.commit(files=[file, {"path": "missing", "row_count": 1}])
    assert reply["error"]["kind"] == "not_found"
    assert worker.query(COUNT) == [[0]]


def test_a_file_with_another_number_of_rows_commits_nothing(worker: Worker) -> None:
    file = worker.stage("a", "raw-a", ["1"])
    reply = worker.commit(files=[{**file, "row_count": 2}])
    assert reply["error"]["kind"] == "permanent"
    assert worker.query(COUNT) == [[0]]


def test_the_view_hides_a_second_copy(worker: Worker) -> None:
    files = [worker.stage("a", "raw-a", ["1", "2"]), worker.stage("b", "raw-b", ["1"], seq=2)]
    worker.commit(files=files)
    rows = worker.query("SELECT event_id, promotion_seq FROM events_current ORDER BY event_id")
    assert rows == [["1", 2], ["2", 1]]


def test_stats_have_the_ends_of_their_window(worker: Worker) -> None:
    fixture = Path(__file__).parents[4] / "contracts/fixtures/records/StageStat.json"
    samples = json.loads(fixture.read_text())
    stat = samples["valid"][0] if "valid" in samples else samples
    worker.commit("stage_stats", rows=[stat])
    rows = worker.query("SELECT stage, records_in, window_start FROM stage_stats")
    assert rows == [[stat["stage"], stat["records_in"], stat["window"]["start"]]]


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
        "ATTACH '/tmp/other.db'",
        "SET enable_external_access = true",
        "SELECT no_such_column FROM events_current",
        "not sql",
        "SELECT * FROM range(1000)",
    ],
)
def test_a_query_can_only_read_the_tables(worker: Worker, sql: str) -> None:
    worker.commit(files=[worker.stage("a", "raw-a", ["1"])])
    reply = worker.query(sql)
    assert reply["error"]["kind"] == "permanent"

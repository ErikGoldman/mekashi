import json
import subprocess
import sys
from collections import Counter
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.fs as pafs
import pyarrow.parquet as pq
import pytest
from pyiceberg.catalog import Catalog
from storage_worker import main, merging, tables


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

    def query(self, sql: str, **scope: Any) -> Any:
        reply = self.ask("query", sql=sql, max_rows=100, scope=scope)
        return reply.get("answer", {}).get("rows", reply)

    def stage(
        self, name: str, raw_object: str, event_ids: list[str], seq: int = 1, ips: str = "a"
    ) -> Any:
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
                "entities": [{"type": "ip", "value": ip} for ip in ips.split()],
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


@pytest.mark.parametrize("retries", ["4", None])
def test_nothing_is_committed_while_the_library_would_retry(
    worker: Worker, retries: str | None
) -> None:
    worker.commit(files=[worker.stage("a", "raw-a", ["1"])])
    with tables.load_or_create(worker.catalog, "events").transaction() as change:
        if retries is None:
            change.remove_properties(*tables.NO_RETRIES)
        else:
            change.set_properties(dict.fromkeys(tables.NO_RETRIES, retries))
    reply = worker.commit(files=[worker.stage("b", "raw-b", ["2"])])
    assert reply["error"]["kind"] == "retryable"
    assert worker.query(COUNT) == [[1]]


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


@pytest.mark.parametrize("table", ["signals", "signal_entities"])
def test_signals_come_back_as_they_were(worker: Worker, table: str) -> None:
    golden = Path(__file__).parents[4] / "contracts/fixtures/golden/syslog"
    records = json.loads((golden / f"{table}.json").read_text())
    worker.commit(table, rows=records)
    for record in records:
        if window := record.pop("window", None):
            record |= {"window_start": window["start"], "window_end": window["end"]}
        columns = ", ".join(record)
        rows = worker.query(f"SELECT {columns} FROM {table}")
        assert list(record.values()) in rows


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


WORKERS = 4
RAW_OBJECTS = [f"raw-{number}" for number in range(6)]
VERSIONS = range(1, 5)
MAX_TRIES = 1_000


def test_racing_workers_add_each_version_once_and_never_an_older_one(worker: Worker) -> None:
    """Each is a real process, and does what the committer in `core/` does."""
    files = {
        (raw_object, seq): worker.stage(f"{raw_object}-{seq}", raw_object, ["1", "2"], seq)
        for raw_object in RAW_OBJECTS
        for seq in VERSIONS
    }

    def commit_all(_: int) -> int:
        with running_worker(worker.folder) as ask:
            return sum(commit_unless_newer(ask, *key, file) for key, file in files.items())

    with ThreadPoolExecutor(WORKERS) as threads:
        conflicts = list(threads.map(commit_all, range(WORKERS)))

    assert sum(conflicts) > 10, "the workers hardly met"
    # Not a query, because the view hides rows that are there twice.
    rows = tables.load_or_create(worker.catalog, "events").scan().to_arrow().to_pylist()
    stored = Counter((row["raw_object_id"], row["promotion_seq"]) for row in rows)
    assert stored == {(raw_object, VERSIONS[-1]): 2 for raw_object in RAW_OBJECTS}
    past = worker.ask("commits_after", table="events", snapshot_id=None)["answer"]["commits"]
    added = [item for commit in past for item in commit["items"]]
    for raw_object in RAW_OBJECTS:
        seqs = [item["seq"] for item in added if item["key"] == raw_object]
        assert seqs == sorted(set(seqs))


def known(worker: Worker, ip: str) -> list[str]:
    files = worker.ask("what_is_known", entity={"type": "ip", "value": ip})["answer"]
    return sorted(file["facts"] for file in files)


def test_the_index_knows_which_files_are_about_an_entity(worker: Worker) -> None:
    assert worker.ask("update_value_index")["answer"] == {"added": 0, "removed": 0}
    worker.commit(files=[worker.stage("a", "raw-a", ["1"], ips="b it's")])
    assert known(worker, "it's") == ["not_indexed"]
    assert worker.ask("update_value_index")["answer"] == {"added": 1, "removed": 0}
    assert known(worker, "it's") == ["has_something"]
    assert known(worker, "it") == ["has_nothing"]
    worker.commit(files=[worker.stage("b", "raw-b", ["2"], ips="c")])
    assert known(worker, "c") == ["has_nothing", "not_indexed"]


def test_the_index_forgets_files_that_were_replaced(worker: Worker) -> None:
    worker.commit(files=[worker.stage("a", "raw-a", ["1"], ips="a")])
    worker.ask("update_value_index")
    replay = worker.stage("a2", "raw-a", ["1"], seq=2, ips="b")
    worker.commit(files=[replay], replaced_raw_objects=["raw-a"])
    assert known(worker, "a") == ["not_indexed"]
    assert worker.ask("update_value_index")["answer"] == {"added": 1, "removed": 1}
    assert worker.ask("update_value_index")["answer"] == {"added": 0, "removed": 0}
    assert known(worker, "a") == ["has_nothing"]
    assert known(worker, "b") == ["has_something"]


def test_a_query_about_an_entity_sees_only_its_events(worker: Worker) -> None:
    worker.commit(files=[worker.stage("a", "raw-a", ["1", "2"], ips="a")])
    worker.commit(files=[worker.stage("b", "raw-b", ["3"], ips="b")])
    about = {"type": "ip", "value": "a"}
    for view in ("events_current", "stored_events"):
        count = f"SELECT count(*) FROM {view}"
        assert worker.query(count) == [[3]]
        assert worker.query(count, about=about) == [[2]]
        assert worker.query(count, about={"type": "user", "value": "a"}) == [[0]]
    paths = [file["path"] for file in worker.ask("what_is_known", entity=about)["answer"]]
    assert worker.query(COUNT, about=about, skipped_files=paths) == [[0]]
    everything = worker.ask("scanned_bytes", scope={})["answer"]
    assert everything > worker.ask("scanned_bytes", scope={"skipped_files": paths[:1]})["answer"]


def test_a_query_cannot_read_the_index(worker: Worker) -> None:
    worker.commit(files=[worker.stage("a", "raw-a", ["1"])])
    worker.ask("update_value_index")
    assert "error" in worker.query("SELECT * FROM value_index")


def fill(worker: Worker, count: int) -> None:
    """Each commit has a copy of event `x`, so all but one of them are hidden."""
    for number in range(count):
        file = worker.stage(f"f{number}", f"raw-{number}", ["x", f"own-{number}"], ips=str(number))
        worker.commit(files=[file], items=[{"key": number}])


def file_count(worker: Worker, table: str = "events") -> int:
    sizes = {size["table"]: size["files"] for size in worker.ask("table_sizes")["answer"]}
    return int(sizes[table])


def snapshot_count(worker: Worker) -> int:
    return len(tables.load_or_create(worker.catalog, "events").history())


ROWS = "SELECT * FROM stored_events ORDER BY raw_object_id, event_id"


def test_a_merge_keeps_every_row_and_the_days_apart(worker: Worker) -> None:
    fill(worker, 9)
    assert worker.ask("merge_small_files")["answer"] == {"merged": 0}
    fill(worker, 1)
    rows, items = worker.query(ROWS), worker.ask("commits_after", table="events", snapshot_id=None)
    # Each commit has events of two days.
    assert file_count(worker) == 20
    snapshots = snapshot_count(worker)
    assert worker.ask("merge_small_files")["answer"] == {"merged": 10}
    # With two, a crash in between would lose the rows or have them twice.
    assert snapshot_count(worker) == snapshots + 1
    assert worker.ask("merge_small_files")["answer"] == {"merged": 10}
    assert worker.ask("merge_small_files")["answer"] == {"merged": 0}
    assert file_count(worker) == 2
    assert worker.query(ROWS) == rows
    after = worker.ask("commits_after", table="events", snapshot_id=None)["answer"]
    assert after["commits"] == items["answer"]["commits"]


def test_a_hidden_copy_survives_a_merge_and_shows_when_the_other_goes(worker: Worker) -> None:
    fill(worker, 10)
    worker.ask("merge_small_files")
    shown = "SELECT raw_object_id FROM events_current WHERE event_id = 'x'"
    assert worker.query(shown) == [["raw-0"]]
    worker.commit(files=[], replaced_raw_objects=["raw-0"])
    assert worker.query(shown) == [["raw-1"]]


def test_a_merge_and_a_commit_do_not_undo_each_other(worker: Worker) -> None:
    fill(worker, 10)
    old = worker.head()
    worker.ask("merge_small_files")
    late = worker.commit(base=old, files=[worker.stage("late", "raw-late", ["late"])])
    assert late["error"]["kind"] == "conflict"
    assert worker.query("SELECT count(*) FROM stored_events") == [[20]]

    table = tables.find(worker.catalog, "events")
    assert table is not None
    worker.commit(files=[], replaced_raw_objects=["raw-3"])
    # It saw the table before the last commit.
    assert merging.merge_in(table) == 0
    assert worker.query("SELECT count(*) FROM stored_events") == [[18]]


def test_nothing_is_merged_or_indexed_while_the_library_would_retry(worker: Worker) -> None:
    fill(worker, 10)
    worker.ask("update_value_index")
    for name in ("events", tables.VALUE_INDEX):
        with tables.load_or_create(worker.catalog, name).transaction() as change:
            change.remove_properties(*tables.NO_RETRIES)
    assert "alarm" in worker.ask("merge_small_files")["error"]["message"]
    worker.catalog.load_table((tables.NAMESPACE, "events")).append(
        worker.catalog.load_table((tables.NAMESPACE, "events")).scan().to_arrow().slice(0, 1)
    )
    assert "alarm" in worker.ask("update_value_index")["error"]["message"]


def test_large_files_are_left_alone(worker: Worker, monkeypatch: pytest.MonkeyPatch) -> None:
    fill(worker, 10)
    monkeypatch.setattr(merging, "SMALL_BYTES", 1)
    assert worker.ask("merge_small_files")["answer"] == {"merged": 0}


def test_a_merge_is_not_larger_than_allowed(
    worker: Worker, monkeypatch: pytest.MonkeyPatch
) -> None:
    fill(worker, 13)
    largest = max(size for _, size in tables.data_files(worker.catalog, "events"))
    monkeypatch.setattr(merging, "MAX_MERGED_BYTES", 12 * largest)
    assert 10 <= worker.ask("merge_small_files")["answer"]["merged"] <= 12


def test_the_index_has_merged_files_and_is_merged_itself(worker: Worker) -> None:
    for number in range(10):
        file = worker.stage(f"i{number}", f"raw-{number}", [str(number)], ips=str(number))
        worker.commit(files=[file])
        worker.ask("update_value_index")
    assert worker.ask("merge_small_files")["answer"] == {"merged": 20}
    assert file_count(worker, "value_index") == 1
    assert known(worker, "3") == ["not_indexed"]
    worker.ask("update_value_index")
    assert known(worker, "3") == ["has_something"]
    assert known(worker, "nobody") == ["has_nothing"]


def test_workers_can_start_together_in_a_new_folder(tmp_path: Path) -> None:
    (tmp_path / "blobs").mkdir()

    def first_answer(_: int) -> Any:
        with running_worker(tmp_path) as ask:
            return ask("commits_after", table="events", snapshot_id=None)

    with ThreadPoolExecutor(12) as threads:
        replies = list(threads.map(first_answer, range(12)))
    assert replies == [{"answer": {"head": None, "commits": []}}] * 12


def commit_unless_newer(ask: Any, raw_object: str, seq: int, file: Any) -> int:
    """Returns how often another worker was faster."""
    for conflicts in range(MAX_TRIES):
        past = ask("commits_after", table="events", snapshot_id=None)["answer"]
        items = [item for commit in past["commits"] for item in commit["items"]]
        stored = [item["seq"] for item in items if item["key"] == raw_object]
        if stored and stored[-1] >= seq:
            return conflicts
        reply = ask(
            "commit",
            table="events",
            base=past["head"],
            files=[file],
            rows=[],
            replaced_raw_objects=[raw_object] if stored else [],
            items=[{"key": raw_object, "seq": seq}],
        )
        if "answer" in reply:
            return conflicts
        assert reply["error"]["kind"] in ("conflict", "retryable"), reply
    raise AssertionError("it never got its turn")


@contextmanager
def running_worker(folder: Path) -> Iterator[Any]:
    program = str(Path(sys.executable).with_name("storage-worker"))
    folders = ["--catalog", str(folder / "iceberg"), "--blobs", str(folder / "blobs")]
    with subprocess.Popen(
        [program, *folders], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
    ) as process:
        assert process.stdin and process.stdout
        stdin, stdout = process.stdin, process.stdout

        def ask(operation: str, **request: Any) -> Any:
            print(json.dumps({"operation": operation, **request}), file=stdin, flush=True)
            return json.loads(stdout.readline())

        yield ask

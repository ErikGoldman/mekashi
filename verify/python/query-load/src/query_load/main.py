"""Measures the questions of an investigation on the local query engine: make load-test-queries"""

import argparse
import statistics
import time
from collections.abc import Iterator
from dataclasses import dataclass, replace
from datetime import date, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

import duckdb
from storage_worker import queries
from storage_worker.queries import Table, Wanted
from storage_worker.sql import has_one_of, parquet

from query_load.made_up_events import FIRST_DAY, write_events, write_index
from query_load.suite import QUESTIONS, Question

MAX_ROWS = 10_000
"""As in the query engine of Storage."""
OUTDATED_COPIES = Table(
    "outdated_copies",
    [("event_id", "VARCHAR"), ("raw_object_id", "VARCHAR"), ("promotion_seq", "BIGINT")],
    [],
)
"""There are none."""


@dataclass(frozen=True)
class Measured:
    question: Question
    seconds: float
    scanned_bytes: int
    """The size of the files that it may read, which is how a cloud estimates the price."""
    rows: int


def measure(events: Table, index: Table, repetitions: int) -> Iterator[Measured]:
    for question in QUESTIONS:
        wanted = _wanted(question)
        table = replace(events, files=_files_for(question, wanted, events, index))
        times = []
        rows = 0
        for _ in range(repetitions):
            started = time.monotonic()
            page = queries.run(
                "local",
                sql=question.sql,
                max_rows=MAX_ROWS,
                wanted=wanted,
                tables=[table, OUTDATED_COPIES],
            )
            rows = len(page["rows"])
            times.append(time.monotonic() - started)
        yield Measured(question, statistics.median(times), size(table), rows)


def _wanted(question: Question) -> Wanted:
    having = []
    if question.about is not None:
        kind, value = question.about
        having.append({"type": kind, "value": value})
    window = None
    if question.days is not None:
        start, end = (
            f"{date.fromisoformat(FIRST_DAY) + timedelta(days=day)}T00:00:00.000Z"
            for day in question.days
        )
        window = {"start": start, "end": end}
    return Wanted(having, window)


def _files_for(question: Question, wanted: Wanted, events: Table, index: Table) -> list[str]:
    """The pipeline leaves out the same files, with the days in Iceberg and with V14."""
    files = events.files
    if question.days is not None:
        days = dict(duckdb.execute(f"SELECT data_file, day FROM {parquet(index.files)}").fetchall())
        files = [file for file in files if days[file] in range(*question.days)]
    if wanted.having:
        sql = f"SELECT data_file FROM {parquet(index.files)} WHERE {has_one_of(wanted.having)}"
        having = {file for (file,) in duckdb.execute(sql).fetchall()}
        files = [file for file in files if file in having]
    return list(files)


def size(table: Table) -> int:
    return sum(Path(file).stat().st_size for file in table.files)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=int, default=10_000_000)
    parser.add_argument("--repetitions", type=int, default=3)
    arguments = parser.parse_args()
    with TemporaryDirectory(prefix="query-load-") as folder:
        started = time.monotonic()
        events = write_events(Path(folder), arguments.events)
        index = write_index(Path(folder), events)
        seconds = time.monotonic() - started
        written = f"{size(events) / 1e9:.1f} GB, written in {seconds:.0f} s"
        print(f"{arguments.events:,} events, {written}\n")
        wrong = []
        for measured in measure(events, index, arguments.repetitions):
            question = measured.question
            print(
                f"{measured.seconds:6.2f} s  {measured.scanned_bytes / 1e9:6.2f} GB  "
                f"{question.asks}",
                flush=True,
            )
            if measured.rows != question.rows:
                wrong.append(f"{question.asks}: {measured.rows} rows and not {question.rows}")
        if wrong:
            raise SystemExit("\n".join(wrong))

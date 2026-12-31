from pathlib import Path

from query_load.made_up_events import write_events, write_index
from query_load.main import measure


def test_each_question_finds_what_happened(tmp_path: Path) -> None:
    events = write_events(tmp_path, 60_000)
    index = write_index(tmp_path, events)
    measured = list(measure(events, index, repetitions=1))
    assert [it.rows for it in measured] == [it.question.rows for it in measured]
    whole_month, with_index = measured[2:4]
    assert with_index.scanned_bytes < whole_month.scanned_bytes / 10

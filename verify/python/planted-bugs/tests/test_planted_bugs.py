from pathlib import Path

import pytest
from planted_bugs.bugs import Bug, planted, read_bugs
from planted_bugs.outcome import Outcome, outcome

ROOT = Path(__file__).parents[4]


def a_bug(old: str) -> Bug:
    return Bug("I1", "a bug", "code.txt", old, "wrong", "true")


def test_each_bug_of_the_list_can_be_planted() -> None:
    for bug in read_bugs((ROOT / "verify/planted_bugs.toml").read_text()):
        assert (ROOT / bug.file).read_text().count(bug.old) == 1, bug.name
        assert bug.old != bug.new


def test_the_list_breaks_every_invariant() -> None:
    with pytest.raises(ValueError, match="no bug breaks I1, I10, I2"):
        read_bugs("bug = []")


def test_a_file_is_as_before_after_a_failure(tmp_path: Path) -> None:
    code = tmp_path / "code.txt"
    code.write_text("one right line")
    with pytest.raises(RuntimeError), planted(a_bug("right"), tmp_path):
        assert code.read_text() == "one wrong line"
        raise RuntimeError
    assert code.read_text() == "one right line"


@pytest.mark.parametrize("old", ["missing", "twice"])
def test_a_bug_needs_exactly_one_place(tmp_path: Path, old: str) -> None:
    (tmp_path / "code.txt").write_text("twice twice")
    with pytest.raises(ValueError, match="and not once"), planted(a_bug(old), tmp_path):
        pass


def test_only_a_failed_test_notices_a_bug() -> None:
    assert outcome(0, "test a ... ok") is Outcome.MISSED
    assert outcome(101, "test a::b ... ok\ntest a::c ... FAILED\n") is Outcome.NOTICED
    assert outcome(1, "FAILED tests/test_a.py::test_b") is Outcome.NOTICED
    assert outcome(101, "error: could not compile `a`") is Outcome.BROKEN

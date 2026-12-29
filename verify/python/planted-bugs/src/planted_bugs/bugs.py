"""The list of bugs, and what it means to plant one."""

import tomllib
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

INVARIANTS = [f"I{number}" for number in range(1, 11)]


@dataclass(frozen=True)
class Bug:
    invariant: str
    name: str
    file: str
    old: str
    new: str
    test: str


def read_bugs(text: str) -> list[Bug]:
    bugs = [Bug(**bug) for bug in tomllib.loads(text)["bug"]]
    if missing := set(INVARIANTS) - {bug.invariant for bug in bugs}:
        raise ValueError(f"no bug breaks {', '.join(sorted(missing))}")
    return bugs


@contextmanager
def planted(bug: Bug, repository: Path) -> Iterator[None]:
    """The file is as before afterwards, whatever happens."""
    path = repository / bug.file
    before = path.read_text()
    if (found := before.count(bug.old)) != 1:
        raise ValueError(f"{bug.file} has `{bug.old}` {found} times, and not once")
    try:
        path.write_text(before.replace(bug.old, bug.new))
        yield
    finally:
        path.write_text(before)

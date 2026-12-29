"""Shows that the tests notice when an invariant of the spec is broken."""

import argparse
import os
import subprocess
import sys
from pathlib import Path

from planted_bugs.bugs import INVARIANTS, Bug, planted, read_bugs
from planted_bugs.copy import update_copy
from planted_bugs.outcome import Outcome, outcome

LIST = "verify/planted_bugs.toml"
COPY = ".planted-bugs/repository"
OUTPUT_SHOWN = 3_000


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("invariants", nargs="*", metavar="INVARIANT", help="such as I3")
    wanted = parser.parse_args().invariants or INVARIANTS
    if unknown := set(wanted) - set(INVARIANTS):
        parser.error(f"unknown: {', '.join(sorted(unknown))}")
    root = Path.cwd()
    bugs = [bug for bug in read_bugs((root / LIST).read_text()) if bug.invariant in wanted]
    copy = root / COPY
    update_copy(root, copy)
    _require_that_tests_pass(sorted({bug.test for bug in bugs}), copy)
    outcomes = [_try(bug, copy) for bug in bugs]
    if any(result is not Outcome.NOTICED for result in outcomes):
        sys.exit("Some bugs were not noticed")


def _require_that_tests_pass(tests: list[str], copy: Path) -> None:
    """Otherwise a failure would say nothing about a bug."""
    for test in tests:
        exit_code, output = _run(test, copy)
        if exit_code != 0:
            sys.exit(f"`{test}` fails without any bug:\n{output[-OUTPUT_SHOWN:]}")


def _try(bug: Bug, copy: Path) -> Outcome:
    with planted(bug, copy):
        result = outcome(*_run(bug.test, copy))
    print(f"{result:8} {bug.invariant:4} {bug.name}", flush=True)
    return result


def _run(command: str, copy: Path) -> tuple[int, str]:
    # The build of the copy must not replace programs that somebody runs.
    environment = os.environ | {"CARGO_TARGET_DIR": str(copy / "target"), "CARGO_INCREMENTAL": "0"}
    environment.pop("VIRTUAL_ENV", None)
    done = subprocess.run(
        command.split(),
        cwd=copy,
        env=environment,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    return done.returncode, done.stdout

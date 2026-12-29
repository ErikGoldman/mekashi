"""Whether a test noticed a bug."""

import re
from enum import StrEnum


class Outcome(StrEnum):
    NOTICED = "noticed"
    MISSED = "MISSED"
    BROKEN = "BROKEN"
    """The tests did not run, for example because the bug does not compile. That shows nothing."""


_FAILED = re.compile(
    r"^test \S+ \.\.\. FAILED$|^FAILED |^Cloud SDK used outside an adapter directory", re.MULTILINE
)


def outcome(exit_code: int, output: str) -> Outcome:
    if exit_code == 0:
        return Outcome.MISSED
    return Outcome.NOTICED if _FAILED.search(output) else Outcome.BROKEN

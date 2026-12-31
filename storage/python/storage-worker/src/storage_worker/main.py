"""Answers one JSON request per line on standard input with one JSON reply per line."""

import argparse
import json
import sys
from typing import Any

from storage_worker import queries, value_index
from storage_worker.connection import Place

# What the caller should do about an error. The names are those of `ErrorKind` in Rust.
_ERROR_KINDS: dict[type[Exception], str] = {
    queries.InvalidQuery: "permanent",
    KeyError: "permanent",
    ValueError: "permanent",
}


def answer(place: Place, request: dict[str, Any]) -> Any:
    match request.pop("operation"):
        case "query":
            wanted = queries.Wanted(**request.pop("wanted"))
            return queries.run(place, wanted=wanted, tables=_tables(request), **request)
        case "outdated_copies":
            return queries.outdated_copies(place, tables=_tables(request), **request)
        case "look_up":
            return value_index.look_up(place, **request)
        case other:
            raise ValueError(f"unknown operation {other}")


def _tables(request: dict[str, Any]) -> list[queries.Table]:
    return [queries.Table(**table) for table in request.pop("tables")]


def reply(place: Place, line: str) -> dict[str, Any]:
    try:
        return {"answer": answer(place, json.loads(line))}
    except Exception as error:
        kinds = (kind for type_, kind in _ERROR_KINDS.items() if isinstance(error, type_))
        message = f"{type(error).__name__}: {error}"
        return {"error": {"kind": next(kinds, "retryable"), "message": message}}


def main() -> None:
    parser = argparse.ArgumentParser(prog="storage-worker")
    parser.add_argument("place", choices=["local", "aws"], help="where the files of the tables are")
    place: Place = parser.parse_args().place
    # Libraries may print, and that must not end up between the replies.
    replies, sys.stdout = sys.stdout, sys.stderr
    for line in sys.stdin:
        print(json.dumps(reply(place, line)), file=replies, flush=True)

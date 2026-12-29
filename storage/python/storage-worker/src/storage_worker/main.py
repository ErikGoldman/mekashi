"""Answers one JSON request per line on standard input with one JSON reply per line."""

import argparse
import json
import sys
import warnings
from pathlib import Path
from typing import Any

import pyarrow.fs as pafs
from pyiceberg.catalog import Catalog

from storage_worker import commits, merging, queries, tables, value_index

# What the caller should do about an error. The names are those of `ErrorKind` in Rust.
_ERROR_KINDS: dict[type[Exception], str] = {
    commits.Conflict: "conflict",
    commits.HistoryGone: "permanent",
    queries.InvalidQuery: "permanent",
    FileNotFoundError: "not_found",
    KeyError: "permanent",
    ValueError: "permanent",
}


def answer(catalog: Catalog, blobs: pafs.FileSystem, request: dict[str, Any]) -> Any:
    match request.pop("operation"):
        case "commits_after":
            return commits.commits_after(catalog, request["table"], request["snapshot_id"])
        case "commit":
            return commits.commit(catalog, blobs, commits.CommitRequest(**request))
        case "query":
            scope = queries.Scope(**request["scope"])
            return queries.run(catalog, request["sql"], request["max_rows"], scope)
        case "scanned_bytes":
            return queries.scanned_bytes(catalog, queries.Scope(**request["scope"]))
        case "merge_small_files":
            return merging.merge_small_files(catalog)
        case "table_sizes":
            return tables.sizes(catalog)
        case "update_value_index":
            return value_index.update(catalog)
        case "what_is_known":
            return value_index.what_is_known(catalog, request["entity"])
        case other:
            raise ValueError(f"unknown operation {other}")


def reply(catalog: Catalog, blobs: pafs.FileSystem, line: str) -> dict[str, Any]:
    try:
        return {"answer": answer(catalog, blobs, json.loads(line))}
    except Exception as error:
        kinds = (kind for type_, kind in _ERROR_KINDS.items() if isinstance(error, type_))
        message = f"{type(error).__name__}: {error}"
        return {"error": {"kind": next(kinds, "retryable"), "message": message}}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--catalog", type=Path, required=True, help="folder of the local tables")
    parser.add_argument("--blobs", required=True, help="folder with the staged files")
    arguments = parser.parse_args()
    warnings.filterwarnings("ignore", message="Delete operation did not match any records")
    # Libraries may print, and that must not end up between the replies.
    replies, sys.stdout = sys.stdout, sys.stderr
    catalog = tables.open_local_catalog(arguments.catalog.resolve())
    blobs = pafs.SubTreeFileSystem(str(Path(arguments.blobs).resolve()), pafs.LocalFileSystem())
    for line in sys.stdin:
        print(json.dumps(reply(catalog, blobs, line)), file=replies, flush=True)

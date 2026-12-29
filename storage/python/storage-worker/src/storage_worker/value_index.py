"""Which entities the events in each file are about, so that a query about one can skip files.

A file never changes, and a commit that replaces rows writes new files. So what the index says
about a file stays true, and it can lag behind.
"""

import duckdb
import pyarrow as pa
import pyarrow.compute as pc
import pyarrow.parquet as pq
from pyiceberg.catalog import Catalog
from pyiceberg.exceptions import CommitFailedException
from pyiceberg.expressions import In

from storage_worker import sql, tables
from storage_worker.commits import Conflict

FILES_PER_COMMIT = 100


def update(catalog: Catalog) -> dict[str, int]:
    """Adds files that the index lacks, and takes out those that the events are no longer in."""
    current = [path for path, _ in tables.data_files(catalog, "events")]
    index = tables.load_or_create(catalog, tables.VALUE_INDEX)
    indexed = set(index.scan(selected_fields=("data_file",)).to_arrow()["data_file"].to_pylist())
    missing = [path for path in current if path not in indexed][:FILES_PER_COMMIT]
    gone = indexed.difference(current)
    if missing or gone:
        tables.refuse_retries(index)
        rows = [{"data_file": path, "entities": _entities_in(path)} for path in missing]
        try:
            with index.transaction() as transaction:
                if gone:
                    transaction.delete(In(term="data_file", literals=tuple(gone)))
                if rows:
                    schema = index.schema().as_arrow()
                    transaction.append(pa.Table.from_pylist(rows, schema=schema))
        except CommitFailedException as error:
            raise Conflict(str(error)) from error
    return {"added": len(missing), "removed": len(gone)}


def what_is_known(catalog: Catalog, entity: dict[str, str]) -> list[dict[str, str]]:
    """What the index says about each file of events. The names are those of `FileFacts` in Rust."""
    index = [path for path, _ in tables.data_files(catalog, tables.VALUE_INDEX)]
    has_entity: dict[str, bool] = {}
    if index:
        statement = f"SELECT data_file, {sql.is_about(entity)} FROM {sql.parquet(index)}"
        has_entity = dict(duckdb.execute(statement).fetchall())
    facts = {None: "not_indexed", False: "has_nothing", True: "has_something"}
    return [
        {"path": path, "facts": facts[has_entity.get(path)]}
        for path, _ in tables.data_files(catalog, "events")
    ]


def _entities_in(path: str) -> list[dict[str, str]]:
    lists = pq.read_table(path, columns=["entities"])["entities"]
    entities = pc.list_flatten(lists).to_pylist()
    unique = {(entity["type"], entity["value"]) for entity in entities}
    return [{"type": type_, "value": value} for type_, value in sorted(unique)]

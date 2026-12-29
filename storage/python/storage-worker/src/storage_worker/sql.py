"""Parts of statements in DuckDB's dialect."""

from collections.abc import Iterable


def quoted(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def parquet(paths: Iterable[str]) -> str:
    listed = ", ".join(quoted(path) for path in paths)
    return f"read_parquet([{listed}], union_by_name=true)"


def is_about(entity: dict[str, str]) -> str:
    """A condition for a row with `entities`."""
    wanted = f"[{quoted(entity['type'])}, {quoted(entity['value'])}]"
    return f"list_contains(list_transform(entities, lambda it: [it.type, it.value]), {wanted})"

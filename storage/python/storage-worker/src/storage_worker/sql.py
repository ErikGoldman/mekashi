"""Parts of statements in DuckDB's dialect."""

from collections.abc import Iterable


def quoted(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def parquet(paths: Iterable[str]) -> str:
    listed = ", ".join(quoted(path) for path in paths)
    return f"read_parquet([{listed}], union_by_name=true)"


def has_one_of(values: Iterable[dict[str, str]]) -> str:
    """A condition for a row with `indexed_values`."""
    wanted = ", ".join(f"[{quoted(it['type'])}, {quoted(it['value'])}]" for it in values)
    found = "list_transform(indexed_values, lambda it: [it.type, it.value])"
    return f"list_has_any({found}, [{wanted}])"

"""Which values the events in each file have, so that a query about one can skip files."""

from collections.abc import Sequence

from storage_worker import sql
from storage_worker.connection import Place, connect


def look_up(
    place: Place, values: Sequence[dict[str, str]], index: Sequence[str]
) -> list[tuple[str, bool]]:
    """For each file that the index has, whether an event in it has one of the values."""
    statement = f"SELECT data_file, {sql.has_one_of(values)} FROM {sql.parquet(index)}"
    with connect(place) as connection:
        return connection.execute(statement).fetchall()

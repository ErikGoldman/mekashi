"""DuckDB, for files of this machine or in S3."""

import os
from collections.abc import Iterator
from typing import Literal

import duckdb

from storage_worker.sql import quoted

Place = Literal["local", "aws"]


def connect(place: Place) -> duckdb.DuckDBPyConnection:
    """It can read all files until the caller forbids that."""
    connection = duckdb.connect()
    if place == "aws":
        for extension in ("httpfs", "aws"):
            # Does nothing if the extension is there already, as in a container.
            connection.execute(f"INSTALL {extension}")
            connection.execute(f"LOAD {extension}")
        connection.execute(f"CREATE SECRET ({', '.join(_s3_options())})")
    return connection


def _s3_options() -> Iterator[str]:
    """The region and the credentials come from the environment, as for every program on AWS."""
    yield "TYPE s3"
    yield "PROVIDER credential_chain"
    yield f"REGION {quoted(os.environ['AWS_REGION'])}"
    # Set for a stand-in. DuckDB does not look at this variable itself.
    endpoint = os.environ.get("AWS_ENDPOINT_URL")
    if endpoint is not None:
        scheme, address = endpoint.split("://")
        yield f"ENDPOINT {quoted(address)}"
        yield f"USE_SSL {scheme == 'https'}"
        yield "URL_STYLE 'path'"

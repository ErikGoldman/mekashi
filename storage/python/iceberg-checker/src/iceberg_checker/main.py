"""Reads and writes our tables with other libraries, and prints one JSON answer:

iceberg-checker local FOLDER read '{"table": "events"}'
"""

import argparse
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import duckdb
from pyiceberg.catalog import Catalog
from pyiceberg.catalog.glue import GlueCatalog
from pyiceberg.catalog.sql import SqlCatalog
from pyiceberg.conversions import from_bytes
from pyiceberg.table import Table

from iceberg_checker import earlier


def open_catalog(place: str, where: str) -> Catalog:
    if place == "local":
        folder = Path(where).resolve()
        folder.mkdir(parents=True, exist_ok=True)
        catalog: Catalog = SqlCatalog(
            "local", uri=f"sqlite:///{folder}/catalog.db", warehouse=f"file://{folder}/tables"
        )
    else:
        region, endpoint = os.environ["AWS_REGION"], os.environ["AWS_ENDPOINT_URL"]
        properties = {
            "warehouse": f"s3://{where}/tables",
            "s3.region": region,
            "s3.endpoint": endpoint,
        }
        glue = {"glue.region": region, "glue.endpoint": endpoint}
        catalog = GlueCatalog("aws", **glue, **properties)
    catalog.create_namespace_if_not_exists(earlier.NAMESPACE)
    return catalog


def describe(table: Table) -> dict[str, Any]:
    """Every row as PyIceberg and DuckDB read it, and what the metadata says."""
    files = [task.file for task in table.scan().plan_files()]
    return {
        "rows": table.scan().to_arrow().to_pylist(),
        "rows_in_duckdb": _rows_in_duckdb(table),
        "schema": str(table.schema()),
        "partition": str(table.spec()),
        "properties": table.properties,
        "history": [
            {
                "id": str(snapshot.snapshot_id),
                "parent": None
                if snapshot.parent_snapshot_id is None
                else str(snapshot.parent_snapshot_id),
                "sequence": snapshot.sequence_number,
                "operation": snapshot.summary.operation.value,
                "summary": snapshot.summary.additional_properties,
                "rows": table.scan(snapshot_id=snapshot.snapshot_id).to_arrow().num_rows,
            }
            for snapshot in table.metadata.snapshots
            if snapshot.summary is not None
        ],
        "files": [
            {
                "path": file.file_path,
                "bytes": file.file_size_in_bytes,
                "rows": file.record_count,
                "day": None if not file.partition else file.partition[0],
                "nulls": _by_column(table, file.null_value_counts),
                "lowest": _bounds(table, file.lower_bounds),
                "highest": _bounds(table, file.upper_bounds),
            }
            for file in files
        ],
    }


def _by_column(table: Table, values: dict[int, Any]) -> dict[str, Any]:
    schema = table.schema()
    return {schema.find_column_name(number) or "?": value for number, value in values.items()}


def _bounds(table: Table, bounds: dict[int, bytes]) -> dict[str, Any]:
    schema = table.schema()
    values = {}
    for number, value in bounds.items():
        kind = schema.find_type(number)
        assert kind.is_primitive
        values[number] = from_bytes(kind, value)  # type: ignore[arg-type]
    return _by_column(table, values)


def _rows_in_duckdb(table: Table) -> list[dict[str, Any]]:
    """DuckDB has a reader for the metadata of its own, which shares no code with PyIceberg."""
    connection = duckdb.connect()
    connection.execute("SET TimeZone = 'UTC'")
    for extension in ("avro", "iceberg", "httpfs"):
        connection.execute(f"INSTALL {extension}")
        connection.execute(f"LOAD {extension}")
    if table.metadata_location.startswith("s3://"):
        address = os.environ["AWS_ENDPOINT_URL"].removeprefix("http://")
        connection.execute(
            f"CREATE SECRET (TYPE s3, KEY_ID 'test', SECRET 'test', REGION 'us-east-1',"
            f" ENDPOINT '{address}', USE_SSL false, URL_STYLE 'path')"
        )
    rows = connection.sql("SELECT * FROM iceberg_scan(?)", params=[table.metadata_location])
    read: list[dict[str, Any]] = rows.to_arrow_table().to_pylist()
    return read


def _to_json(value: object) -> str:
    if isinstance(value, datetime):
        return value.astimezone(UTC).isoformat(timespec="microseconds")
    return str(value)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("place", choices=["local", "aws"])
    parser.add_argument("where", help="the folder or the bucket")
    parser.add_argument("operation", choices=["read", "commit"])
    parser.add_argument("request", type=json.loads)
    arguments = parser.parse_args()
    catalog = open_catalog(arguments.place, arguments.where)
    request = arguments.request
    answer: Any
    match arguments.operation:
        case "read":
            answer = describe(catalog.load_table((earlier.NAMESPACE, request["table"])))
        case "commit":
            answer = earlier.commit(catalog, **request)
    print(json.dumps(answer, default=_to_json))

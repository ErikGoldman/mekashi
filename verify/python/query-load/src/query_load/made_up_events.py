"""The events of a company with one busy source and one attack, in files as Storage writes them."""

from collections.abc import Iterator
from pathlib import Path

import duckdb
import pyarrow as pa
import pyarrow.parquet as pq
from storage_worker.queries import Table
from storage_worker.sql import parquet

FIRST_DAY = "2026-01-01"
DAYS = 30
FILES_OF_A_DAY = 4

ATTACK_DAY = 20
ATTACK_EVENTS = 40
ATTACKER = "203.0.113.66"
VICTIM = "victim@example.com"
"""Works every day, and the attacker logs in as them."""


def attack_event_id(number: int) -> str:
    row = duckdb.execute("SELECT sha256(?)", [f"attack-{number}"]).fetchone()
    assert row is not None
    return str(row[0])


def write_events(folder: Path, events: int) -> Table:
    return _written(folder / "events", _files(events))


def write_index(folder: Path, events: Table) -> Table:
    """What the value index says about each file."""
    connection = duckdb.connect()
    connection.execute("SET TimeZone = 'UTC'")
    rows = connection.sql(f"""
        SELECT filename AS data_file, min(event_time)::DATE - DATE '{FIRST_DAY}' AS day,
            list_distinct(flatten(list(indexed_values))) AS indexed_values
        FROM {parquet(events.files)} GROUP BY filename
    """)
    return _written(folder / "value_index", iter([rows.to_arrow_table()]))


def _written(folder: Path, files: Iterator[pa.Table]) -> Table:
    """With groups of rows as small as those that Storage writes."""
    folder.mkdir()
    paths = []
    for number, rows in enumerate(files):
        path = str(folder / f"{number}.parquet")
        pq.write_table(rows, path, compression="zstd", row_group_size=20_000)
        paths.append(path)
    described = duckdb.execute(f"DESCRIBE FROM {parquet(paths)}").fetchall()
    return Table(folder.name, [(name, kind) for name, kind, *_ in described], paths)


def _files(events: int) -> Iterator[pa.Table]:
    in_a_file = events // (DAYS * FILES_OF_A_DAY)
    for day in range(DAYS):
        for part in range(FILES_OF_A_DAY):
            yield _usual_events(day, part, in_a_file)
        if day == ATTACK_DAY:
            yield _attack()


def _usual_events(day: int, part: int, count: int) -> pa.Table:
    start = 86_400_000 * day + 86_400_000 // FILES_OF_A_DAY * part
    step = 86_400_000 // FILES_OF_A_DAY / count
    return _events(
        f"""SELECT 'usual-{day}-{part}-' || i AS name, '{day}-{part}' AS raw_object_id,
                {start} + (i * {step})::BIGINT AS after_ms,
                (hash(i, {day}, {part}) % 1_000_000_007)::BIGINT AS chance,
                CASE WHEN i % 1000 = 0 THEN '{VICTIM}'
                    ELSE 'person-' || chance % 2000 || '@example.com' END AS user_name,
                '10.' || chance % 7 || '.' || chance % 251 || '.' || chance % 241 AS ip,
                ['GetObject', 'PutObject', 'AssumeRole', 'DescribeInstances', 'ConsoleLogin']
                    [1 + chance % 5] AS operation,
                chance % 50 = 4 AS failed
            FROM range({count}) numbers(i)"""
    )


def _attack() -> pa.Table:
    """Failed logins, one that works, and then what an attacker does."""
    start = 86_400_000 * ATTACK_DAY + 10_800_000
    return _events(
        f"""SELECT 'attack-' || i AS name, 'attack' AS raw_object_id,
                {start} + i * 20_000 AS after_ms, i AS chance, '{VICTIM}' AS user_name,
                '{ATTACKER}' AS ip,
                CASE WHEN i <= 30 THEN 'ConsoleLogin' ELSE 'CreateAccessKey' END AS operation,
                i < 30 AS failed
            FROM range({ATTACK_EVENTS}) numbers(i)"""
    )


def _events(facts: str) -> pa.Table:
    """The hashes stand for request IDs and the like, which do not compress."""
    connection = duckdb.connect()
    connection.execute("SET TimeZone = 'UTC'")
    rows: pa.Table = connection.sql(f"""
        SELECT 1::BIGINT AS schema_version, md5(name) AS trace_id, sha256(name) AS event_id,
            md5(name || 'r') AS record_id, 0::BIGINT AS position, raw_object_id,
            'cloudtrail' AS source_id, 'cloudtrail-parser' AS parser_id, 1::BIGINT AS promotion_seq,
            TIMESTAMPTZ '{FIRST_DAY} 00:00:00+00' + to_milliseconds(after_ms) AS event_time,
            json_object('class_uid', 3002, 'activity_id', 1, 'severity_id', 1,
                'status_id', if(failed, 2, 1),
                'metadata', json_object('version', '1.3.0', 'uid', md5(name || 'u'),
                    'product', json_object('name', 'CloudTrail', 'vendor_name', 'AWS')),
                'cloud', json_object('provider', 'AWS', 'region', 'eu-west-1'),
                'actor', json_object('user', json_object('name', user_name, 'type', 'IAMUser',
                    'uid', md5(user_name))),
                'src_endpoint', json_object('ip', ip),
                'http_request', json_object('user_agent', 'aws-cli/2.' || chance % 30),
                'api', json_object('operation', operation,
                    'request', json_object('uid', md5(name || 'q')))
            )::VARCHAR AS ocsf,
            json_object('requestParameters', json_object('bucketName', 'bucket-' || chance % 900,
                'key', md5(name || 'k')))::VARCHAR AS unmapped,
            [{{'type': 'ip', 'value': ip}}, {{'type': 'user', 'value': user_name}}]
                AS indexed_values
        FROM ({facts})
    """).to_arrow_table()
    return rows

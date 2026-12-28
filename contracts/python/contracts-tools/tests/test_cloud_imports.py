from pathlib import Path

import pytest
from contracts_tools.cloud_imports import find_violations


@pytest.mark.parametrize(
    ("path", "text"),
    [
        ("ingest/crates/api/Cargo.toml", '[dependencies]\naws-sdk-s3 = "1"'),
        ("ingest/crates/api/Cargo.toml", '[dependencies]\ns3 = {package = "aws-sdk-s3"}'),
        ("ingest/crates/api/Cargo.toml", '[target."cfg(unix)".dependencies]\naws-config = "1"'),
        ("Cargo.toml", '[workspace.dependencies]\ngoogle-cloud-storage = "1"'),
        ("storage/python/db/pyproject.toml", '[project]\ndependencies = ["boto3>=1"]'),
        (
            "storage/python/db/pyproject.toml",
            '[dependency-groups]\ndev = ["google-cloud-bigquery"]',
        ),
        ("storage/python/db/db.py", "import boto3"),
        ("storage/python/db/db.py", "def f():\n    from google.cloud import storage"),
        ("storage/python/db/db.py", "from google import cloud"),
        ("console/ts/web/package.json", '{"dependencies": {"@aws-sdk/client-s3": "3"}}'),
        ("console/ts/web/package.json", '{"dependencies": {"s3": "npm:@aws-sdk/client-s3@3"}}'),
        ("console/ts/web/a.ts", 'import { S3 } from "@aws-sdk/client-s3";'),
        ("console/ts/web/a.tsx", "const s = await import('@google-cloud/storage');"),
        ("console/ts/web/a.ts", 'import "@aws-sdk/client-s3";'),
    ],
)
def test_a_cloud_sdk_is_found(tmp_path: Path, path: str, text: str) -> None:
    write(tmp_path, path, text)
    assert len(find_violations(tmp_path, [path])) == 1


@pytest.mark.parametrize(
    ("path", "text"),
    [
        ("adapters/crates/aws/Cargo.toml", '[dependencies]\naws-sdk-s3 = "1"'),
        ("budget/adapters/crates/bedrock/Cargo.toml", '[dependencies]\naws-sdk-bedrock = "1"'),
        ("storage/adapters/python/athena/a.py", "import boto3"),
        ("ingest/crates/api/Cargo.toml", '[dependencies]\nserde = "1"'),
        ("ingest/crates/api/Cargo.toml", '[dependencies]\naws-lc-rs = "1"'),
        ("storage/python/db/db.py", "import google.protobuf\nfrom . import boto3"),
        ("console/ts/web/a.ts", 'import { parse } from "./aws.ts";'),
        ("ingest/README.md", "We never import boto3."),
    ],
)
def test_other_code_is_allowed(tmp_path: Path, path: str, text: str) -> None:
    write(tmp_path, path, text)
    assert find_violations(tmp_path, [path]) == []


def write(root: Path, path: str, text: str) -> None:
    (root / path).parent.mkdir(parents=True, exist_ok=True)
    (root / path).write_text(text)

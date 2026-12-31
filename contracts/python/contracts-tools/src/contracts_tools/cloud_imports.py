"""Fails if application code depends on a cloud SDK (invariant I10).

Checks the dependencies of every Rust, Python and TypeScript package, and also the imports in
Python and TypeScript, where a package installed for someone else can be imported by accident.
"""

import ast
import json
import re
import subprocess
import sys
import tomllib
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

SDK_DIRECTORIES = (
    "adapters/",
    "budget/adapters/",
    "storage/adapters/",
    "deploy/aws/",
    "deploy/crates/aws-pipeline/",
)
"""Only code here may use a cloud SDK: Workstream B's adapters, the model providers' adapters,
the Athena and BigQuery engines, and the program that gives the adapters to the stages."""

CLOUD_SDK = re.compile(
    r"^(@aws-sdk|@aws-crypto|@smithy|@google-cloud|@googleapis|aws-(?!lc-)|aws_(?!lc_)|boto3|botocore|"
    r"aioboto|aiobotocore|s3fs|gcsfs|rusoto|google-cloud|google_cloud|google\.cloud|"
    r"google-auth|google\.auth|google-api|googleapis|gcloud|firestore|gcp_|gcp-)"
)
TYPESCRIPT_IMPORT = re.compile(r"""(?:\bfrom|\bimport|\bimport\(|\brequire\()\s*["']([^"']+)["']""")


def cargo_dependencies(text: str) -> Iterator[str]:
    manifest = tomllib.loads(text)
    tables = [manifest, manifest.get("workspace", {}), *manifest.get("target", {}).values()]
    for table in tables:
        for kind in ("dependencies", "dev-dependencies", "build-dependencies"):
            for name, spec in table.get(kind, {}).items():
                yield spec.get("package", name) if isinstance(spec, dict) else name


def pyproject_dependencies(text: str) -> Iterator[str]:
    manifest = tomllib.loads(text)
    project = manifest.get("project", {})
    yield from project.get("dependencies", [])
    for group in project.get("optional-dependencies", {}).values():
        yield from group
    for group in manifest.get("dependency-groups", {}).values():
        yield from (entry for entry in group if isinstance(entry, str))


def npm_dependencies(text: str) -> Iterator[str]:
    manifest: dict[str, Any] = json.loads(text)
    for kind in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        for name, version in manifest.get(kind, {}).items():
            yield version.removeprefix("npm:") if version.startswith("npm:") else name


def python_imports(text: str) -> Iterator[str]:
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            yield from (f"{node.module}.{alias.name}" for alias in node.names)


def typescript_imports(text: str) -> Iterator[str]:
    yield from TYPESCRIPT_IMPORT.findall(text)


def _reader_for(path: Path) -> Callable[[str], Iterator[str]] | None:
    by_name = {
        "Cargo.toml": cargo_dependencies,
        "pyproject.toml": pyproject_dependencies,
        "package.json": npm_dependencies,
    }
    by_suffix = {
        ".py": python_imports,
        ".ts": typescript_imports,
        ".tsx": typescript_imports,
        ".js": typescript_imports,
        ".mjs": typescript_imports,
    }
    return by_name.get(path.name) or by_suffix.get(path.suffix)


def find_violations(root: Path, paths: list[str]) -> list[str]:
    violations = []
    for path in paths:
        reader = _reader_for(Path(path))
        if reader is None or path.startswith(SDK_DIRECTORIES):
            continue
        used = reader((root / path).read_text())
        violations += [f"{path}: {name}" for name in used if CLOUD_SDK.match(name.lower())]
    return violations


def _files_in_repository(root: Path) -> list[str]:
    """Tracked files, and new ones that git does not ignore."""
    command = ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"]
    listing = subprocess.run(command, cwd=root, capture_output=True, text=True, check=True).stdout
    return [path for path in listing.split("\0") if path and (root / path).is_file()]


def main() -> None:
    root = Path.cwd()
    if violations := find_violations(root, _files_in_repository(root)):
        sys.exit("Cloud SDK used outside an adapter directory:\n  " + "\n  ".join(violations))

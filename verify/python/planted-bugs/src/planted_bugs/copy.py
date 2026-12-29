"""A copy of the repository, so that a bug never gets into the files that somebody works on."""

import filecmp
import shutil
import subprocess
from pathlib import Path


def update_copy(repository: Path, copy: Path) -> None:
    """Leaves alone what has not changed, so that little has to be built again."""
    files = _files_in(repository)
    copy.mkdir(parents=True, exist_ok=True)
    if (copy / ".git").exists():
        for gone in _files_in(copy) - files:
            (copy / gone).unlink()
    else:
        subprocess.run(["git", "init", "--quiet"], cwd=copy, check=True)
    for file in files:
        source, target = repository / file, copy / file
        if target.exists() and filecmp.cmp(source, target, shallow=False):
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        shutil.copymode(source, target)
    _use_the_built_core(repository, copy)
    subprocess.run(["uv", "sync", "--all-packages", "--locked", "--quiet"], cwd=copy, check=True)


def _files_in(repository: Path) -> set[str]:
    command = ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"]
    listed = subprocess.run(command, cwd=repository, check=True, capture_output=True, text=True)
    files = (file for file in listed.stdout.split("\0") if file)
    return {file for file in files if (repository / file).is_file()}


def _use_the_built_core(repository: Path, copy: Path) -> None:
    link = copy / "core/.bazel"
    if not link.is_symlink():
        link.symlink_to(repository / "core/.bazel")

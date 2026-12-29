#!/usr/bin/env bash
# Gets the pinned Rattle compiler and points Bazel at it.
#
# The compiler is a community build. Its publisher says that Rattle's own bootstrap gives the same
# file, which takes hours to check. core/UNPROVED.md says who has checked it.
set -euo pipefail

commit=3237c1496bb7566637d2bacf51c67d8c984d4e56
archive_url=https://github.com/CS21B043/rattle-bench/releases/download/rattle-3237c1496/rattle-3237c1496-x86_64-linux.tar.zst
archive_sha256=05c736b843a8db2713e532f3c047bb35ba4d3f7d05e24341dc5c36dc4b74af8d
compiler_sha256=f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0

toolchain="${RATTLE_TOOLCHAIN:-$HOME/.cache/rattle-toolchain}"
cache="${SIEM_CORE_CACHE:-$HOME/.cache/siem-core}"
source="$toolchain/src"
compiler="$source/rattle/build/rattle"

fail() {
  echo "setup.sh: $1" >&2
  exit 1
}

check_machine() {
  [ "$(uname -sm)" = "Linux x86_64" ] || fail "Rattle runs only on x86-64 Linux"
  grep -qw avx2 /proc/cpuinfo || fail "Rattle needs a processor with AVX2"
  needs bazel git sha256sum
}

needs() {
  for tool in "$@"; do
    command -v "$tool" > /dev/null || fail "$tool is missing"
  done
}

# Other projects may share the folder, so an existing checkout is never changed.
check_out_source() {
  if [ ! -d "$source/.git" ]; then
    git clone -q --filter=blob:none https://github.com/anthropics/rattle.git "$source"
    git -C "$source" checkout -q "$commit"
  fi
  [ "$(git -C "$source" rev-parse HEAD)" = "$commit" ] ||
    fail "$source has another version of Rattle. Set RATTLE_TOOLCHAIN to a new folder"
}

install_compiler() {
  [ ! -e "$compiler" ] || return 0
  needs curl tar zstd
  local work
  work="$(mktemp -d)"
  curl -fsSL -o "$work/rattle.tar.zst" "$archive_url"
  echo "$archive_sha256  $work/rattle.tar.zst" | sha256sum --check --quiet
  mkdir "$work/unpacked"
  tar --zstd -xf "$work/rattle.tar.zst" -C "$work/unpacked"
  install -D "$(find "$work/unpacked" -type f -name rattle)" "$compiler"
  rm -r "$work"
}

point_bazel_at_rattle() {
  cat > "$(dirname "$0")/user.bazelrc" <<END
common --override_module=rattle=$source/rattle
build --sandbox_add_mount_pair=$toolchain
build --disk_cache=$cache
END
}

check_machine
check_out_source
install_compiler
echo "$compiler_sha256  $compiler" | sha256sum --check --quiet || fail "$compiler is not the pinned compiler"
point_bazel_at_rattle
echo "Ready. Run: make check-core"

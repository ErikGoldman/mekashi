# `make -j check check-core` runs everything CI runs.
# rustup installs cargo here, which is not always on the PATH.
export PATH := $(HOME)/.cargo/bin:$(PATH)

.PHONY: local setup setup-core stages check-core check generate check-generated check-rust check-python check-typescript check-cloud-imports chaos planted-bugs

local: stages
	uv sync --all-packages --locked --quiet
	cargo run --release -p local-pipeline

setup:
	uv sync --all-packages --locked
	npm ci

# Gets the Rattle compiler, about 1 GB.
setup-core:
	core/setup.sh

# The programs that the pipeline uses. Needs `make setup-core` once.
stages:
	cd core && bazel build //batcher //parse_worker //committer //detector //scorer //group_reviewer //investigator //silence_check //slow_attack //volume_check //query_route //spend_counter //parser_promotion //parser_repairer //alerter //raw_retention //record_marker //model_choice //case_status //inbox_cleanup

check: check-generated check-rust check-python check-typescript check-cloud-imports

generate:
	uv run contracts-codegen

check-generated:
	uv run contracts-codegen --check

check-rust: stages
	cargo fmt --all --check
	cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
	cargo test --workspace --locked

check-python:
	uv run ruff format --check .
	uv run ruff check .
	uv run mypy .
	uv run pytest -q

check-typescript:
	npx --no-install tsc --project .
	npm test --workspaces --if-present

# Disturbs every call between processes in many more ways than `make check` does.
chaos: stages
	CHAOS_RUNS=$${CHAOS_RUNS:-2000} cargo test --locked -p local-pipeline --test chaos

# Breaks each invariant of the spec in a copy of the code, and fails if no test notices.
planted-bugs: stages
	uv run planted-bugs $(BUGS)

check-cloud-imports:
	uv run check-cloud-imports

# Proves the programs, and tests the finished ones. Needs `make setup-core` once.
check-core:
	! grep -rnE 'proved|axioms' core --include=BUILD.bazel
	cd core && bazel build //...
	cargo test --locked -p decision-programs --features finished-programs

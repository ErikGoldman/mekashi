# `make -j check` runs everything CI runs.
# rustup installs cargo here, which is not always on the PATH.
export PATH := $(HOME)/.cargo/bin:$(PATH)

.PHONY: local setup check generate check-generated check-rust check-python check-typescript check-cloud-imports

local:
	cargo run --release -p local-pipeline

setup:
	uv sync --all-packages --locked
	npm ci

check: check-generated check-rust check-python check-typescript check-cloud-imports

generate:
	uv run contracts-codegen

check-generated:
	uv run contracts-codegen --check

check-rust:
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

check-cloud-imports:
	uv run check-cloud-imports

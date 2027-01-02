# `make -j check check-core` runs everything CI runs.
# rustup installs cargo here, which is not always on the PATH.
export PATH := $(HOME)/.cargo/bin:$(PATH)

# The programs of the core that the pipeline uses.
PROGRAMS := batcher parse_worker committer detector scorer group_reviewer investigator silence_check slow_attack volume_check lateness_check copies_wanted spending_limit look_check query_route spend_counter parser_promotion parser_repairer alerter raw_retention record_marker model_choice case_status inbox_cleanup session_check one_time_code table_change row_search merge_choice

# For `make image`. Any program that builds images like Docker will do.
CONTAINERS ?= docker
IMAGE ?= siem

.PHONY: image local setup setup-core stages check-core check generate check-generated check-rust check-python check-typescript check-cloud-imports check-deployment chaos planted-bugs load-test load-test-queries load-test-tables evaluate-parser-repair evaluate-group-review evaluate-investigation evaluate-rule-writing

local: stages
	uv sync --all-packages --locked --quiet
	cargo run --release -p local-pipeline

setup:
	uv sync --all-packages --locked
	npm ci

# Gets the Rattle compiler, about 1 GB.
setup-core:
	core/setup.sh

# Needs `make setup-core` once.
stages:
	cd core && bazel build $(addprefix //,$(PROGRAMS))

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

# Sends a burst to an idle pipeline and measures it. Takes about two minutes on an otherwise idle machine. The numbers can be
# changed, for example with LOAD_SOURCE=syslog LOAD_EVENTS_PER_SECOND=1000 LOAD_EVENTS_PER_REQUEST=1 LOAD_SECONDS=20.
load-test: stages
	cargo test --release --locked -p verify --test burst -- --ignored --nocapture

# Measures the questions of an investigation on a table with a month of made-up events. QUERY_EVENTS changes how many.
load-test-queries: export QUERY_EVENTS ?= 10000000
load-test-queries:
	uv sync --all-packages --locked --quiet
	uv run query-load --events $(QUERY_EVENTS)

# Measures what a commit and a search for files cost after many commits. Takes some minutes.
load-test-tables: stages
	cargo run --release --locked -p storage --example table_costs

# Costs money: the model repairs the parsers for FORMATS changed log formats, and stops before it costs more than LIMIT_USD.
# It needs ANTHROPIC_API_KEY, EVALUATED_MODEL, REVIEWER_MODEL, their prices, and LIMIT_USD. verify/evaluations/README.md has an example.
evaluate-parser-repair: export FORMATS ?= 202
evaluate-parser-repair: stages
	cargo test --release --locked -p verify --test parser_repair -- --ignored --nocapture

# Costs money, and has the same settings without a reviewer: the model reviews GROUPS_TRIED groups of weak signals.
evaluate-group-review: export GROUPS_TRIED ?= 300
evaluate-group-review: stages
	cargo test --release --locked -p verify --test group_review -- --ignored --nocapture

# Costs money, and has the same settings without a reviewer: the model investigates INCIDENTS_TRIED seeded incidents.
evaluate-investigation: export INCIDENTS_TRIED ?= 50
evaluate-investigation: stages
	cargo test --release --locked -p verify --test investigation -- --ignored --nocapture

# Costs money, and has the same settings without a reviewer: the model writes detection rules for WISHES_TRIED wishes.
evaluate-rule-writing: export WISHES_TRIED ?= 34
evaluate-rule-writing: stages
	cargo test --release --locked -p verify --test rule_writing -- --ignored --nocapture

# Breaks each invariant of the spec in a copy of the code, and fails if no test notices.
planted-bugs: stages
	uv run planted-bugs $(BUGS)

check-cloud-imports:
	uv run check-cloud-imports

# Builds the container that deploy/aws runs. Push it to the registry of the account, and give its digest to OpenTofu.
image: stages
	cargo build --release --locked -p aws-pipeline
	deploy/image/stage.sh $(CURDIR)/target/image $(PROGRAMS)
	$(CONTAINERS) build --platform linux/amd64 --file deploy/image/Containerfile --tag $(IMAGE) target/image

# Deploys to a stand-in for AWS on this machine, runs every service there with its own rights, and removes everything again.
# Needs OpenTofu, and the internet once for its provider.
check-deployment: stages
	cargo build --locked -p aws-pipeline
	uv run pytest -q deploy/aws/tests/check_deployment.py

# Proves the programs, and tests the finished ones. Needs `make setup-core` once.
check-core:
	! grep -rnE 'proved|axioms' core --include=BUILD.bazel
	cd core && bazel build //...
	cargo test --locked -p decision-programs --features finished-programs

# Handoff: contracts version 1

## What works

- Types for Rust, Python and TypeScript, generated from one set of schemas. All three accept the
  same valid samples and reject the same invalid ones.
- Portable interfaces in Rust, with a fake of each that passes the shared scenarios.
- Golden fixtures for three sources. The syslog signal has three entities, as the Storage handoff
  requires.
- What a parser program gets and returns, and the columns of finished files, in `PARSERS.md`. Storage (H)
  has not reviewed the columns yet.
- The raw object format, in `RAW_OBJECTS.md`, with a golden raw object and `RawObjectRef` per source.
- The messages of every program, in `DECISION_MESSAGES.md`, with known answers.
  `core/HANDOFF.md` says which programs exist.
- An example in each language: a Rust stage, a Python worker and browser code.

Run `make setup`, then `make -j check`.

## What does not work yet

- `FakeModelGateway` does not check a planned output against `output_schema`.
- `GroupingSetting` cannot express that `keep_severe` plus `keep_newest` is at most 2,000. `score::save_grouping`
  checks it.

## Not covered by a contract

The spec has these cross between workstreams without defining them. Send a proposal before building
on a guess.

| Gap | Affects |
| --- | --- |
| Writing a secret. `Secrets` can only read, but the console stores credentials of models, channels and identity providers | B, L |

## Assumptions

- 350,000 bytes is a safe KV value limit on every target. B should confirm it.

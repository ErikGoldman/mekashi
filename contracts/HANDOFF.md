# Handoff: contracts version 1

## What works

- Types for Rust, Python and TypeScript, generated from one set of schemas. All three accept the
  same valid samples and reject the same invalid ones.
- Portable interfaces in Rust, with a fake of each that passes the shared scenarios.
- Golden fixtures for three sources. The syslog signal has three entities, as the Storage handoff
  requires.
- An example in each language: a Rust stage, a Python worker and browser code.

Run `make setup`, then `make -j check`.

## What does not work yet

- CI is written but has never run, because the repository has no remote. Its steps are the same make
  targets that pass locally.
- `FakeModelGateway` does not check a planned output against `output_schema`.
- `GroupingSetting` cannot express that `keep_severe` plus `keep_newest` is at most 2,000. The writer
  must check it.

## Not covered by a contract

The spec has these cross between workstreams without defining them. Send a proposal before building
on a guess.

| Gap | Affects |
| --- | --- |
| The byte format of a raw object. V3 defines it, so the fixtures have no `RawObjectRef` or framed object | D, F, G |
| A source record: name, credential, enabled | F, G, L |
| A parser version record: code path, tests path, promotion state | G, H, L |
| Writing a secret. `Secrets` can only read, but the console stores model credentials | B, L |
| The messages between a Rust service and the Rattle program. D defines them, and every caller of V1 to V16 needs them | D, E to K |
| The messages between Rust and Storage's Python worker. Only H needs them | H |

## Assumptions

- 350,000 bytes is a safe KV value limit on every target. B should confirm it.

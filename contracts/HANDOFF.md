# Handoff: contracts version 1

## What works

- Types for Rust, Python and TypeScript, generated from one set of schemas. All three accept the
  same valid samples and reject the same invalid ones.
- Portable interfaces in Rust, with a fake of each that passes the shared scenarios.
- Golden fixtures for three sources. The syslog signal has three entities, as the Storage handoff
  requires.
- What a parser program gets and returns, and the columns of staged files, in `PARSERS.md`. Storage (H)
  has not reviewed the columns yet.
- The raw object format, in `RAW_OBJECTS.md`, with a golden raw object and `RawObjectRef` per source.
- The messages of V1 to V7 and V17 to V19, in `DECISION_MESSAGES.md`, with known answers.
  `core/HANDOFF.md` says which programs exist.
- An example in each language: a Rust stage, a Python worker and browser code.

Run `make setup`, then `make -j check`.

## What does not work yet

- `FakeModelGateway` does not check a planned output against `output_schema`.
- `GroupingSetting` cannot express that `keep_severe` plus `keep_newest` is at most 2,000. The writer
  must check it.

## Not covered by a contract

The spec has these cross between workstreams without defining them. Send a proposal before building
on a guess.

| Gap | Affects |
| --- | --- |
| How Parsers learn that a raw object's events are committed. `BatchCommitted` has the object's ID, but the key of its `RawObjectStatus` needs the source and path | G, H |
| The history of parsers: tests, promotion state and who approved it. `ActiveParser` has only the one in use | G, H, L |
| Writing a secret. `Secrets` can only read, but the console stores model credentials | B, L |
| The messages of V8, V10 to V14 and V16. The others are in `DECISION_MESSAGES.md` | D, E, H to K |
| Which parser version a `StagedFile` belongs to. Without it, a replay cannot take away the parse failures of the older parser | G, H |

## Assumptions

- 350,000 bytes is a safe KV value limit on every target. B should confirm it.

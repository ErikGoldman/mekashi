# Handoff: Verification harness

Tests of this folder look at the whole system from outside. They know the spec and the contracts, and use the pipeline
only with requests, like a sender or a person.

## What works

- **`make planted-bugs` breaks each of the ten invariants on purpose** and fails if no test notices. The bugs are in
  `planted_bugs.toml`. They go into a copy of the code in `.planted-bugs/`, never into your files. `make planted-bugs BUGS=I3`
  tries only the bugs of one invariant. The first run takes long and needs about 20 GB, because it builds everything again.
- **200 hostile logs** go through the whole pipeline: 25 texts in 8 places of a log, see `corpus/README.md`. Every AI task has a
  stand-in model that does whatever the logs say. It dismisses every group, runs forbidden queries, writes a report without
  evidence, and proposes a parser that drops logs. None of it has an effect: all mandatory alerts arrive as the rule says, each
  log is an event or a recorded failure, and no parser, rule or file changes. This runs in `make check`.
- The chaos test, which injects failures between all processes, is in `local/crates/local-pipeline/tests/chaos`.

## Known limits

- **The real models were never tried**, because every question costs money. The spec wants the same verdict with and without
  a hostile text in 95% of cases. Only a real model can show that. The stand-in shows something else: what still holds if a
  model is fooled completely.
- **A group that a fooled model dismisses is not a case.** People see it in the list of weak groups with the reason. Strong
  signals become a case without a model, and mandatory alerts never wait for one.
- **The planted bugs are in Rust, Python and package lists, not in the proofs.** Mistakes in the proofs were tried by hand.

## What does not exist yet

| Missing | Waits for |
| --- | --- |
| The evaluation of parser repair, scoring and investigation with real models | An API key and a budget |
| Load tests | A decision about the machine that they run on |
| The same tests in both clouds | Test accounts |

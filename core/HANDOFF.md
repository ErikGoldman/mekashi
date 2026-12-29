# Handoff: Verified core

| Program | State |
| --- | --- |
| V2 `raw_retention` | Proved, tested from outside, and ready for a service |
| V3 `record_framing` | The same |
| V4 `commit_planner` | The same |
| V7 `batch_disposition` | The same |
| V17 `inbox_cleanup` | The same |
| V18 `batch_split` | The same |
| V19 `parse_accounting` | The same |
| V20 `commit_trace` | Proved and tested from outside. Only tests use it |
| V21 `ingest_trace` | The same |
| V1, V5, V6 | Not started. Their stages do not exist |

- `messages/` has what every program needs: splitting a request, reading numbers, texts and lists, and
  messages on standard input and output. `lemmas/Lists.antt` proves that a list can be read in only one way.
- `commits/` has the rule for versions, which V4 and V20 share.
- `ingest_trace/` and `commit_trace/` show how to prove a protocol between processes: the steps in `specs/`,
  what they guarantee in `proofs/Meaning.antt`, and a program that checks a record of real steps. Start with
  `ingest_trace/`, which is simpler. The chaos test writes the record, in
  `local/crates/local-pipeline/tests/chaos/journal/`.
- `crates/decision-programs` is the Rust client. It starts a program, gives it a time limit, and starts a
  new one after any failure.
- `raw_retention/` shows the pattern for the next program: the rule in `specs/`, the code in `src/`.
  `batch_disposition/` shows it for a request with lists.
  Break the code on purpose to see that the build refuses it.

`local/` still uses the stand-ins, so that `make local` does not need the Rattle compiler. The tests
compare each stand-in with its proved program.

While you edit a proof, `cd core && bazel run //raw_retention:raw_retention.dev` takes about 2 seconds.

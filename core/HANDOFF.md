# Handoff: Verified core

| Program | State |
| --- | --- |
| V2 `raw_retention` | Proved, tested from outside, and ready for a service |
| V7 `batch_disposition` | The same |
| V1, V3 to V6 | Not started. Use the stand-ins in `siem_contracts::testing` |

- `messages/` has what every program needs: reading numbers, texts and lists, and messages on standard
  input and output. `lemmas/Lists.antt` proves that a list can be read in only one way.
- `crates/decision-programs` is the Rust client. It starts a program, gives it a time limit, and starts a
  new one after any failure.
- `raw_retention/` shows the pattern for the next program: the rule in `specs/`, the code in `src/`.
  `batch_disposition/` shows it for a request with lists.
  Break the code on purpose to see that the build refuses it.

`local/` still uses the stand-ins, so that `make local` does not need the Rattle compiler. The tests
compare the stand-ins of V2 and V7 with the proved programs.

While you edit a proof, `cd core && bazel run //raw_retention:raw_retention.dev` takes about 2 seconds.

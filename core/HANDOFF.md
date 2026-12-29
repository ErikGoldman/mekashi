# Handoff: Verified core

| Program | State |
| --- | --- |
| V2 `raw_retention` | Proved, tested from outside, and ready for a service |
| V1, V3 to V7 | Not started. Use the stand-ins in `siem_contracts::testing` |

- `messages/` has what every program needs: reading numbers, and messages on standard input and output.
- `crates/decision-programs` is the Rust client. It starts a program, gives it a time limit, and starts a
  new one after any failure.
- `raw_retention/` shows the pattern for the next program: the rule in `specs/`, the code in `src/`.
  Break the code on purpose to see that the build refuses it.

`local/` still uses the stand-ins, so that `make local` does not need the Rattle compiler. The tests
compare the stand-in of V2 with the proved program.

While you edit a proof, `cd core && bazel run //raw_retention:raw_retention.dev` takes about 2 seconds.

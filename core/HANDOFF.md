# Handoff: Verified core

| Program | State |
| --- | --- |
| V2 `raw_retention` | Proved, tested from outside, and ready for a service |
| V17 `inbox_cleanup` | The same |
| V20 `commit_trace` | Proved and tested from outside. Only tests use it |
| V21 `ingest_trace` | The same |
| V22 `batcher` | Proved, tested from outside, and used by Ingest, `make local` and the chaos test |
| V23 `parse_worker` | The same for Parsers |
| V25 `committer` | The same for Storage |
| V24 `end_to_end` | Proved. It has no code, and joins V20 to V23 and V25 |
| V1, V5, V6 | Not started. Their stages do not exist |

- `messages/` has what every program needs: splitting a request, reading numbers, texts and lists, and
  messages on standard input and output. `lemmas/Lists.antt` proves that a list can be read in only one way.
- `raw_files/` has the format of raw files, which V22 and V23 share.
- `stages/` has what every program that runs a stage needs: receiving a batch, and calls to the service.
- `batcher/`, `parse_worker/` and `committer/` show how a program runs a whole stage. Only `outside.rt` reaches other systems, and only it can
  change a `Batch`. Each function there says in `requires` what must be confirmed before, and in `ensures` what
  is known after. The program calls the service over standard input and output, so the verdict covers the
  finished machine code. If it were linked with Rust, a verdict would cover only the code before
  translation, and a memory error in any Rust library could break it.
- `calls.rt`, `replies.rt`, `format.rt` and `limits.rt` have numbers that both sides need. Rust compiles these very
  files too, with `#[path]`, so nothing is written twice. They may hold only constants of plain numbers.
- `commits/` has the rule for versions, which V20 and V25 share.
- `ingest_trace/` and `commit_trace/` show how to prove a protocol between processes: the steps in `specs/`,
  what they guarantee in `lemmas/Meaning.antt`, and a program that checks a record of real steps. Start with
  `ingest_trace/`, which is simpler. The chaos test writes the record, in
  `local/crates/local-pipeline/tests/chaos/journal/`.
- `end_to_end/` joins the protocols and the stages. `lemmas/Runs.antt` places the run of a program among the steps
  of others, and `Batcher.antt`, `ParseWorker.antt` and `Storage.antt` prove that their steps are allowed.
- A package can import only from a library. So each program above that others need is a library with a `main.rt` of
  one call. `programs.bzl` declares both. What others may import is in `lemmas/`, and `proofs/` is private.
- `crates/decision-programs` is the Rust client. It starts a program, gives it a time limit, and starts a
  new one after any failure.
- `raw_retention/` shows the pattern for the next program: the rule in `specs/`, the code in `src/`.
  Break the code on purpose to see that the build refuses it.

`local/` uses the three proved stages, which have no second version in Rust, so `make local` needs the Rattle
compiler. It still uses stand-ins for the programs that only decide. The tests compare each stand-in with its
proved program.

While you edit a proof, `cd core && bazel run //raw_retention:raw_retention.dev` takes about 2 seconds.

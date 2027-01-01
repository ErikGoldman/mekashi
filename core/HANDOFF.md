# Handoff: Verified core

| Program | State |
| --- | --- |
| V2 `raw_retention` | Proved, tested from outside, and used by `make local` and the chaos test |
| V1 `spend_counter` | Proved, tested from outside, and used by the crate `budget` |
| V5 `parser_promotion` | Proved, tested from outside, and used by Parsers |
| V13 `silence_check` | Proved, tested from outside, and used by Detection |
| V17 `inbox_cleanup` | The same as V2 |
| V20 `commit_trace` | Proved and tested from outside. Only tests use it |
| V21 `ingest_trace` | The same |
| V22 `batcher` | Proved, tested from outside, and used by Ingest, `make local` and the chaos test |
| V23 `parse_worker` | The same for Parsers |
| V25 `committer` | The same for Storage |
| V24 `end_to_end` | Proved. It has no code, and joins V20 to V23 and V25 |
| V26 `table_commits` | Proved. It has no code, and is about how workers change an Iceberg table |
| `catalog_seam` | Proved. It has no code, and joins V26 with V20 |
| V27 `detector` | Proved, tested from outside, and used by `make local` and the chaos test |
| V28 `detection_seam` | Proved. It has no code, and joins V20, V27 and V46, while people change the rules |
| `committer_seam` | Proved. It has no code, and says what a run of V25 means for one key of a table. V24 and `appended_rows` use it |
| `appended_rows` | Proved. It has no code, and joins V25 with V28: signals get into their tables once |
| `failures_seam` | Proved. It has no code, and joins the tables of events and of parse failures |
| V29 `scorer` | Proved, tested from outside by the crate `score`, and used by `make local` and the chaos test |
| V30 `shared_groups` | Proved. It has no code, and is about several scorers at once |
| `scoring_seam` | Proved. It has no code, and joins V30 with V29 |
| V31 `alerter` | Proved, tested from outside by the crate `console`, and used by `make local` and the chaos test |
| V32 `record_marker` | Proved, tested from outside, and used by Parsers |
| V33 `deletion_seam` | Proved. It has no code, and joins V2, V20 and V32 |
| V6 `group_reviewer` | Proved, tested from outside by the crate `score`, and used by `make local` and the chaos test |
| V12 `investigator` | Proved, tested from outside by the crate `investigate`, and used by `make local` and the chaos test |
| `waiting_list` | Proved. It has no code, and is about things that wait while several processes change them and work on them |
| `waiting_seam` | Proved. It has no code, and joins `waiting_list` with V6 and V12 |
| `case_spending` | Proved. It has no code, and is about several investigations of one case at once |
| `spending_seam` | Proved. It has no code, and joins `case_spending` with V12 |
| V34 `case_status` | Proved, tested from outside, and used by the crates `score` and `investigate` |
| V38 `session_check` | Proved, tested from outside, and used by the crate `sign-in` |
| V39 `one_time_code` | The same |
| V36 `slow_attack` | Proved, tested from outside, and used by the search for slow attacks |
| V37 `volume_check` | Proved, tested from outside, and used by the check of how much each source sends |
| V43 `lateness_check` | Proved, tested from outside, and used by the search for machines that are never up to date |
| V44 `copies_wanted` | Proved, tested from outside, and used on AWS to start and stop copies of the programs |
| V45 `spending_limit` | Proved, tested from outside, and used to pause the work at an amount for a day |
| V47 `short_list` | Proved. It has no code. `storage` keeps to its rules, which tests check |
| V49 `replaced_files` | Proved. It has no code. `storage` and `detect` keep to its rules, which tests check |
| V46 `look_check` | Proved, tested from outside, and used by the detector to leave out groups that can have no new match |
| `findings_seam` | Proved. It has no code, and joins V13, V36 and V37 with the tables of signals |
| V14 `query_route` | Proved, tested from outside, and used by the crate `storage` |
| V48 | Proved, in the lemmas of `query_route`. It has no code. `storage` keeps to it, which tests check |
| V35 `parser_repairer` | Proved, tested from outside by the crate `parsers`, and used by `make local` and the chaos test |
| `repair_seam` | Proved. It has no code, and joins V23 and V35: parse workers and repairers at once |
| `file_merging` | Proved. It has no code, and is about merges, commits and replays in any order |
| `search_by_day` | Proved. It has no code, and is about queries that read only the files of some days |
| V40 `table_change` | Proved, tested from outside, and used by the crate `iceberg-tables`. Its lemmas give V26 and `file_merging` what they assume |
| V41 `row_search` | Proved, tested from outside, and used by the crate `iceberg-tables` |
| V42 `merge_choice` | The same as V41 |
| V8 `model_choice` | Proved, tested from outside, and used by the crate `model-gateway` |

- `messages/` has what every program needs: splitting a request, reading numbers, texts and lists, and
  messages on standard input and output. `lemmas/Lists.antt` proves that a list can be read in only one way.
- `raw_files/` has the format of raw files, which V22 and V23 share.
- `number_list/` has how V37 and V43 read a list of numbers in a question.
- `findings/` has what V36 and V37 share: whether to tell people of something that is found again and again.
- `stages/` has what every program that runs a stage needs: receiving a batch, calls to the service, and where each
  message goes in the end.
- `batcher/`, `parse_worker/`, `committer/`, `detector/` and `scorer/` show how a program runs a
  whole stage. Only `outside.rt` reaches other systems, and only it can change a `Batch`. Each function there says in `requires` what must be confirmed before, and in `ensures` what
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
- `commit_trace/lemmas/OneMore.antt` says what one more step at the end changes. Every seam about a table needs it.
- `end_to_end/` joins the protocols and the stages. `lemmas/Runs.antt` places the run of a program among the steps
  of others, and `Batcher.antt`, `ParseWorker.antt` and `Storage.antt` prove that their steps are allowed.
- `scorer/` keeps a log of confirmed facts, and checks it before each important step. That needs far fewer loop
  invariants than the other programs have. Start a new stage from it.
- `group_reviewer/` and `waiting_list/` are the smallest example of a stage with a proof about many workers beside it.
- `alerter/` is the smallest stage. `lemmas/Channels.antt` shows how to join one run of a program with what earlier
  runs left behind.
- `detection_seam/` shows how to state a promise about many raw files at once.
- `deletion_seam/` is the smallest seam, and joins two programs that only decide with a protocol. It shows how to state
  that something stays true forever after.
- `appended_rows/` shows how little a new promise needs if `committer_seam/` has the steps already.
- `table_commits/` is a protocol too, but with a state that is easier to read than a record of steps.
- A package can import only from a library. So each program above that others need is a library with a `main.rt` of
  one call. `programs.bzl` declares both. What others may import is in `lemmas/`, and `proofs/` is private.
- `crates/decision-programs` is the Rust client. It starts a program, gives it a time limit, and starts a
  new one after any failure.
- `raw_retention/` shows the pattern for the next program: the rule in `specs/`, the code in `src/`.
  Break the code on purpose to see that the build refuses it.

`local/` uses all proved stages, which have no second version in Rust, so `make local` needs the Rattle
compiler. It runs the proved programs that only decide as well. Tests of `ingest/` use stand-ins for two of them,
and other tests compare each stand-in with its proved program.

While you edit a proof, `cd core && bazel run //raw_retention:raw_retention.dev` takes about 2 seconds.

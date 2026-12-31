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
- **50 incidents with a known root cause** show how well a model investigates, see `evaluations/README.md`. They are a draft.
- **300 groups of weak signals** show how well a model reviews groups, see `evaluations/README.md`. The labels are a draft.
- **202 changed log formats** show how well a model repairs parsers, see `evaluations/README.md`. `make check` tries 24 of them
  with stand-ins: one that knows the solution, one that gives up, two that the pipeline must refuse, and two whose mistakes the grades must show.
  `make evaluate-parser-repair` asks a real model and costs money. Nobody has run it yet.
- The chaos test, which injects failures between all processes, is in `local/crates/local-pipeline/tests/chaos`.

- **`make load-test` sends a burst to an idle pipeline**: 10,000 events per second for a minute, as the spec wants. It uses
  real HTTP, the local queue and tables, and all stages. Then it compares each acknowledged request with the table. It is
  not a part of `make check`, because a slow machine must not fail a build.

  Results of 2026-12-29 on a developer's machine with 32 threads, with 100 events in each request:

  | Measured | CloudTrail | Syslog | Spec |
  | --- | --- | --- | --- |
  | Lost events, of 600,000 and 300,000 | 0 | 0 | 0 |
  | 95% of the events ready for queries after | 9 s | 7 s | 120 s |
  | The rules had seen all events, after the last one arrived | 6 s | 6 s | |
  | Most memory of the pipeline, without the Python worker and the sandboxes | 2.4 GB | 0.9 GB | |

  The burst of syslog took 30 seconds. One of its 100 lines is a failed login, so the counting rules have work. They have none
  with CloudTrail. In three minutes of CloudTrail the queue of the detector did not grow.

- **`make load-test-queries` asks thirteen questions of an investigation** about one attack in a month of made-up events, and
  checks each answer. It uses the local query engine directly, without the pipeline around it.

  Results of 2026-12-31 with 10 million events of one source, 1.8 GB, with 2 GB of memory and 8 threads:

  | Question | Time | Files it may read |
  | --- | --- | --- |
  | The events of the signal | 0.5 s | 1.8 GB |
  | What else the address did in that hour | 0.3 s | 1.8 GB |
  | What the address did in the whole month | 1.0 s | 1.8 GB |
  | The same, with the value index | 0.03 s | under 0.01 GB |
  | Who used the address, in the days around the attack | 0.04 s | under 0.01 GB |
  | The newest logs of somebody who is there every day | 1.0 s | 1.8 GB |
  | The same of the last day | 0.1 s | 0.06 GB |
  | The new events that the detector reads | 0.6 s | 1.8 GB |
  | The same, if it knows their day | 0.08 s | 0.06 GB |
  | When the user came from each address for the first time | 1.0 s | 1.8 GB |
  | What almost nobody ever does | 1.0 s | 1.8 GB |
  | Failed logins of each day | 1.2 s | 1.8 GB |
  | The newest events with a text, as on the page | 1.3 s | 1.8 GB |

  The searches on the page, the rules and the investigator all name their days. The times do not have the start of the program that
  runs the query, about half a second.

## Known limits

- **The estimate of what a query reads looks at its range of time, not at the SQL.** A time that is only in the SQL lowers
  nothing. In a cloud that charges by size, the limit of $0.10 for a query can refuse such a question.
- **A value that is there every day gains nothing from the value index.** Only a range of time makes a question about it cheap.
- **The detector falls behind if a source sends very many events that a counting rule counts.** For each batch it reads all of them
  again that are in the same window. With 100 failed logins per second its queue began to grow after 90 seconds. Then alerts
  of that source and all others come later, but none is lost.
- **The local queue accepts only about 110 requests per second**, because each waits for the disk. So a burst of requests with one
  event each was never tried at full speed. That needs a cloud queue.

- **The real models were never tried**, because every question costs money. The spec wants the same verdict with and without
  a hostile text in 95% of cases. Only a real model can show that. The stand-in shows something else: what still holds if a
  model is fooled completely.
- **A group that a fooled model dismisses is not a case.** People see it in the list of weak groups with the reason. Strong
  signals become a case without a model, and mandatory alerts never wait for one.
- **A repaired parser can still make one event out of two**, if all words of the log are in it. The model itself says how many
  events a log has, and nobody else knows. The evaluation shows how often it happens. A parser that leaves words out does
  not go live.
- **The planted bugs are in Rust, Python and package lists, not in the proofs.** Mistakes in the proofs were tried by hand.

## What does not exist yet

| Missing | Waits for |
| --- | --- |
| The evaluation of parser repair with a real model | An API key and a budget |
| The evaluation of scoring with a real model | A person who agrees to the labels in `src/weak_groups`, a key and a budget |
| The evaluation of investigation with a real model | A person who agrees to the incidents in `src/seeded_incidents`, a key and a budget |
| Load tests in a cloud, with real costs, for uploads and for queries | Test accounts |
| The same tests in both clouds | Test accounts |

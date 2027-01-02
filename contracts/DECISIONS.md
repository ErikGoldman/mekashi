# Decisions

Choices made where the spec was unclear, or where following it exactly would have caused a defect.

## Languages

Approved by the project owner on 2026-12-28. This replaces the spec's language split.

| Language | Used for |
| --- | --- |
| Rattle | Every decision that needs no I/O and no foreign library |
| Rust | Everything that touches a queue, a store, a model or the network, including the console API |
| Python | A worker process inside Storage: SQL translation and running queries |
| TypeScript | The console's browser code |

- **Only Rust has the portable interfaces and fakes.** Python and TypeScript get record types and
  validation. Workstream B writes its adapters once, in Rust.
- **Python never reads a queue or records a cost.** A Rust service starts the worker, sends it work and
  handles its failures, as with the Rattle program.
- **Storage publishes `QueryEngine` as a Rust crate.** It starts the Python worker in the caller's own
  container, so Detection and Investigation do not call another stage. Storage's own service is the
  only one that commits.

### What goes in Rattle

The rule: if it decides and does not do, write it in Rattle. The Rust service collects the facts, asks
the Rattle program, and carries out the answer. Rattle's library has no JSON or SHA-256, so Rust also
parses records and creates IDs.

The spec's V1, V2 and V5 stay as they are, and V1 only counts and alerts. V3, V4, V6 and V7 became part of the programs that run a whole
stage (V22, V23, V6 and V25), which decide the same things without a second program. These join them, in order of what a mistake would cost. The
properties are proposals for Workstream D to refine. V9 (nested budget holds) and V15 (investigation
depth) were dropped.

| ID | Module | Used by | Property to prove |
| --- | --- | --- | --- |
| V8 | Model choice | E | A model that is disabled or may not receive log content is never chosen |
| V10 (now in V29 and V30) | Live group update | J | The total count is exact, and a less severe signal never pushes out a more severe one from the severe list |
| V11 (now V30) | Case merging | J | No signal is lost, and groups that share a signal end in one case |
| V12 | Report check | K | A report with a claim that lacks a saved query result is refused. It became part of the program that runs the stage |
| V13 | Silence check | I | A silent machine raises one signal per silence, and a retired machine raises none |
| V14 | Query routing | H | A file that is not in the value index is always scanned |
| V34 (new) | Closing cases | J | A closed case has a verdict of somebody who saw all its signals |
| V36 (new) | Slow attacks | I | Many weak signals about one entity give one signal a week at most, and none is forgotten |
| V37 (new) | Volume check | I | A source that suddenly sends far fewer or far more logs gives one signal a day at most, and a quiet weekend gives none |
| V43 (new) | Machines that are never up to date | I | A machine whose newest log is always old is flagged, and one that was offline and catches up is not |
| V35 (new) | Parser repair | G | No log is forgotten that a parser could not read, and no parser goes live unchecked |
| V16 (now in V29) | Math score | J | The score stays between 0 and 100, and never overflows |

`core/PROPERTIES.md` has the exact promises for the code that exists, including V1, V2, V5, V6, V8, V12, V13, V14 and
V17 to V37. Most were found while writing it.

These cannot be in Rattle:

| Part | Reason |
| --- | --- |
| Cloud adapters, HTTPS endpoints, model calls | They need cloud SDKs. A foreign function's contract is an unproved axiom, and one false axiom voids every guarantee |
| Parser runtime | VRL is a Rust library |
| SQL translation, DuckDB | Python and C++ libraries |
| Browser code | Rattle builds only x86-64 Linux programs |

This raises the stakes of the spec's warning. Rattle is an unmaintained research preview that says not
to use it for deployment, and it now makes 17 decisions instead of 7. The project owner accepted that
risk for all decision logic on 2026-12-28. The spec's safeguards apply to all of them: safe failure,
tests of the finished program, a pinned toolchain, and an entry in `core/UNPROVED.md` until the proof
passes. The spec's own come first, because gates 2 to 4 depend on them.

## Differences from the spec

| Decision | Reason |
| --- | --- |
| `signal_id` hashes the entities when a signal has no events | The spec hashes the rule, version, window and event IDs. A silent-machine signal has no events, so two machines silent in one window would share an ID and one alert would be lost |
| KV keys have a `partition` and a `sort` part | `query` needs a partition on DynamoDB. With one flat key it would have to scan the table |
| KV writes take an optional `expires_at` | Live group records must expire, and the interface has no delete |
| `ModelGateway.complete` and `QueryEngine.run` also take a `SpendContext` | They must record the cost, which needs the request, stage and source |
| `complete` can return `no_usable_model` | The model registry section requires this case to be recorded and alerted |
| Model input keeps `instructions` and `untrusted` apart | It puts invariant I8 into the type |

## Added records

| Record | Reason |
| --- | --- |
| `event_files` and `failure_files` in `ParsedBatch` | One message names all files of a raw file. They are finished files of the tables, so that whoever changes a table does not read the rows. The spec writes failures apart from the batch, and then the two tables can end with the results of different parsers |
| `ParserTest`, and versions of `ActiveParser` | A parser must pass every older test, and people must be able to go back. Neither had a record |
| `CostLogEntry` | `cost_log` is written by E, stored by H and read by L. Its `cost_id` names one payment, so that a repeated message adds no second row |
| `SettingChange` and the setting records | L writes them, and F, G, J and E read them |
| `CommonEntity` | People mark what many share, and the page lists it. The spec only says that it carries less weight |
| `Source` | F checks the credential of every request, and L creates it. It holds digests, so no stage can read a credential back |
| `RawObjectStatus` | V2 needs the state of every record before it allows a delete, and no record held it. It lives in the KV store, because Parsers update it. `promotion_seq` says which parser the states are about, so that a late result of an older one changes nothing |
| `source_id`, `raw_object_path` and `record_states` in `ParsedBatch` | Storage sends the message back to Parsers once the events are stored. These fields say what to mark, without another look at the files |
| `ActiveParser` | The parser runtime needs the program and `promotion_seq` of each source, and no record held them. It lives in the KV store, because every worker reads it for every raw object |
| `TaskAssignment.previous` | People must be able to go back to the models that a task had before |
| `EnvelopeHeader` | A raw object stores the body as original bytes, beside the rest of the envelope |
| `Alert` and `AlertChannel` | The spec raises alerts but does not say who receives them |

`StageStat.skipped` was added for invariant I6, and `StageStat.stat_id` so that a retry is not counted
twice. `value_index` has no row schema because only Storage
reads and writes it. `QueryRequest.having` names the values that a query is about, and `window` its range of time, because Storage cannot find
them out from the statement. `BatchCommitted` names the files with the new events, so
that the detector needs no query.

## Changes of settings

- **Whoever changes a setting does it through `SettingEditor`**, which notes who, when, the old value and the new one. It covers
  budgets, time to live, group fields, grouping, common entities, models, task assignments, alert channels and watched senders. Detection rules and
  parsers have versions of their own.
- **The note is written before the change**, so that no change goes unnoticed. After a crash between the two, a note can remain of a
  change that did not happen.
- **To remove a setting is to let it expire now**, because the key-value interface has no delete.

## Counts and trends

- **Each stage puts one `StageStat` on the stats queue for each piece of work**, such as one raw object.
- **Storage collects them and appends them to `stage_stats`**, one row per `stage`, `source_id` and
  `stat_id`. A repeated message adds no second row.
- **Rows are kept and never summed up in place**, so the console can chart any period by hour, day or
  month with a query.

## Signals and alerts

Decided by the project owner on 2026-12-28.

- **A signal** is a match of a detection rule. **An alert** is a message to people.
- **A signal can be a mandatory alert.** Its rule sets `mandatory_alert`, and Detection sends an alert
  at once, unconditionally. No score or model can stop it.
- **It is otherwise an ordinary signal.** It is stored, scored, grouped and investigated like any
  other.
- **Every case starts as a simple investigation** and goes deeper only when that is not enough.

## Budgets

Decided by the project owner on 2026-12-28. This replaces the spec's holds and its enforce mode.

- **A budget is an alert on daily and monthly spending.** It never blocks, delays or degrades work.
- **Every paid call still has its own cost limit,** so one query or model call cannot run without bound.
- **Nothing stops a loop that keeps spending.** People see the alerts and stop it themselves.

## Alert channels

Any stage puts an `Alert` on a queue. Console reads it and posts it to every enabled `AlertChannel`.

- **A channel is a webhook with a JSON payload.** Slack needs no code of its own, only a payload.
  `console/DECISIONS.md` says how to keep Slack from reading links and mentions in the text of an attacker.
- **AI can write the payload, and only the payload.** It uses the `draft_alert_payload` task. The
  result is data with placeholders, so no generated code ever runs. A person tests and saves it.
- **The webhook URL is a secret,** because it is often the only credential.
- **TODO (v2): routing.** Version 1 sends every alert to every enabled channel. Version 2 should let
  a channel choose alerts, for example by kind and severity.

## Search and times

- **An index type is a name and a way to compare**, such as `email` without upper and lower case. People can add types, and
  a type can have several fields in one source. Fields for all sources and those of one source add up.
- **`entities` and `indexed_values` are two lists.** The first decides which signals belong together, and a value too many
  there joins attacks that have nothing to do with each other. The second only helps to find events, so more is better.
- **An event has `received_at`.** The time in a log can be wrong or late, and both the check of times and the search for late
  machines compare the two.

## Other choices

- **`newest_received_at` is in the reference of a raw object**, and goes on with `ParsedBatch` and `BatchCommitted`. The detector notes with it how far it
  is, also for a file without events. The status had it beside the reference before. It is required, so messages of an older version
  cannot be read. Nothing is deployed yet.
- **Timestamps** are text with exactly three decimals and a Z. Text order equals time order, and
  every service writes the same bytes. Finer precision survives only in the raw object.
- **Scores** are whole numbers from 0 to 100. Proofs about them need no rounding, and a model's score
  does not look more exact than it is.
- **Snapshot IDs** are text, because JavaScript cannot hold a 64-bit integer.
- **SDK directories** include `budget/adapters` and `storage/adapters`, because the spec gives E the
  model adapters and H the Athena and BigQuery engines.
- **`Budget`** is an interface of its own, so E can replace the fake without touching the gateways.
- **KV keys have the size limits of DynamoDB on every target.** Names from logs go through `text_in_key`, which replaces a very
  long one by its digest. Otherwise an attacker with a long user name could stop the work on their own signals.

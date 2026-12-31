# Messages between Rust and the Rattle programs

Each module of the verified core is one program. A Rust service starts it, writes requests to its
standard input and reads replies from its standard output. This file describes the bytes. The fields
of each question and answer are in `crates/siem-contracts/src/decisions/messages.rs`, and
`suite/decisions.json` has known answers for every program that only decides.

## Rules

- The service sends one request and waits for its reply before it sends the next.
- The program answers every request it can frame. It exits when its input ends.
- The program keeps nothing between requests.
- After a timeout or a bad reply the service stops the program and starts a new one. A late reply
  could otherwise be taken for the next answer.
- A program writes nothing else to standard output. Standard error is for people.

## Message

| Bytes | Request | Reply |
| --- | --- | --- |
| 4 | Length of the rest, at most 80 MiB | The same |
| 2 | Protocol version, now 1 | Not present |
| 8 | Request ID, chosen by the service | The same ID, or 0 if it could not be read |
| 1 | Not present | 0: an answer follows. 1: refused, and nothing follows |
| ... | Question | Answer |

A program refuses a request that is damaged, has bytes left over, or has another protocol version.

## Encoding

The encoding is [Borsh](https://borsh.io), which has one valid form for every value.

| Type | Bytes |
| --- | --- |
| `u8`, `u16`, `u32`, `u64` | Little-endian |
| `bool` | One byte, 0 or 1 |
| `String`, `Vec<u8>` | `u32` length, then the bytes. A `String` is UTF-8 |
| `Vec<T>` | `u32` count, then each item |
| `Option<T>` | 0 for none, or 1 and then the value |
| Struct | Its fields in order |
| Enum | One byte for the variant, counted from 0, then its fields |

Any other value of a `bool`, `Option` or enum byte is damage.

## Programs

| ID | Program | If it fails, the caller |
| --- | --- | --- |
| V1 | `spend_counter` | Lets the work go on and raises an alarm |
| V2 | `raw_retention` | Keeps the raw object |
| V5 | `parser_promotion` | Does not promote |
| V6 | `group_reviewer` | Leaves the group unreviewed, and retries. It runs a whole stage, as below |
| V8 | `model_choice` | Asks no model, and says that it failed |
| V12 | `investigator` | Leaves the case waiting, and retries an hour later. It runs a whole stage, as below |
| V13 | `silence_check` | Changes nothing, and asks again later |
| V17 | `inbox_cleanup` | Keeps the copy |
| V20 | `commit_trace` | Fails the test. No service asks it |
| V21 | `ingest_trace` | The same |
| V22 | `batcher` | Retries every message. It runs a whole stage, as below |
| V23 | `parse_worker` | The same |
| V25 | `committer` | The same |
| V27 | `detector` | The same |
| V29 | `scorer` | The same |
| V31 | `alerter` | The same |
| V32 | `record_marker` | Changes nothing, hands on nothing, and retries |
| V34 | `case_status` | Leaves the case as it is, and retries |
| V36 | `slow_attack` | Sends no signal, and asks again |
| V37 | `volume_check` | Sends no signal, and asks again |
| V38 | `session_check` | Does nothing for the request |
| V39 | `one_time_code` | Refuses the code |
| V43 | `lateness_check` | Flags nobody, and asks again |
| V44 | `copies_wanted` | Leaves as many copies as there are, and asks again |
| V45 | `spending_limit` | Goes on as before, and asks again |
| V46 | `look_check` | Reads the events |
| V14 | `query_route` | Reads every file, and raises an alarm |
| V40 | `table_change` | Changes nothing, and retries |
| V41 | `row_search` | The same |
| V42 | `merge_choice` | Merges nothing, and tries again later |
| V35 | `parser_repairer` | Leaves the logs unread, and retries 30 minutes later. It runs a whole stage, as below |

There is no V3, V4, V7, V9, V15, V18 or V19. V10, V11 and V16 became V29
and V30. V24, V26, V28, V30 and V33 are proofs without a program. Their workstream proposes them with Workstream D.

## Programs that run a stage

Such a program also calls the service while it handles a request. The types are in
`crates/siem-contracts/src/decisions/stages.rs`. Rust and Rattle read the numbers of the calls and replies from
the same files, `calls.rt` of each program and `core/stages/src/replies.rt`.

| Bytes | Message of the program | Reply of the service |
| --- | --- | --- |
| 4 | Length of the rest | The same |
| 8 | Request ID | Not present |
| 1 | 0: the outcome follows. 1: refused. 2: a call follows | Not present |
| ... | Outcome or call | The reply to that call |

- The program waits for the reply to each call before it does anything else.
- The service says "done" only if it knows that the step happened. After any error it says "not done".
- If the service has to stop, it stops the program too. Every step can be repeated.
- The time limit is for each answer or call of the program. It leaves out the time that the service takes.

## Known answers

Each entry in `suite/decisions.json` has the request and the reply in hex, without the length prefix,
and both in readable form. Workstream D runs them against the finished programs, and every deployment
runs them on the real host. They are examples and do not replace the proofs.

## Choices to review

- **V1 only counts and alerts.** It never blocks work. A cost that arrives late counts on the current
  day, and a cost that is recorded twice counts twice, which only makes an alert early.
- **V2 takes the state of each record, not totals.** With totals, one record counted twice could hide
  one that was never parsed.

# Messages between Rust and the Rattle programs

Each module of the verified core is one program. A Rust service starts it, writes requests to its
standard input and reads replies from its standard output. This file describes the bytes. The fields
of each question and answer are in `crates/siem-contracts/src/decisions/messages.rs`, and
`suite/decisions.json` has known answers for every program.

## Rules

- The service sends one request and waits for its reply before it sends the next.
- The program answers every request it can frame. It exits when its input ends.
- The program keeps nothing between requests. All state is in the question and the answer.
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
| V3 | `record_framing` | Encoding: keeps the messages queued. Decoding: retries, and never skips the object |
| V4 | `commit_planner` | Retries the batch and commits nothing |
| V5 | `parser_promotion` | Does not promote |
| V6 | `escalation` | Leaves the group unreviewed, and retries |
| V7 | `batch_disposition` | Retries every message |
| V17 | `inbox_cleanup` | Keeps the copy |
| V18 | `batch_split` | Stores nothing, and retries the messages |
| V19 | `parse_accounting` | Hands on nothing, and retries the raw object |
| V20 | `commit_trace` | Fails the test. No service asks it |
| V21 | `ingest_trace` | The same |

V8, V10 to V14 and V16 have no messages yet. There is no V9 or V15. Their workstream proposes them with Workstream D.

## Known answers

Each entry in `suite/decisions.json` has the request and the reply in hex, without the length prefix,
and both in readable form. Workstream D runs them against the finished programs, and every deployment
runs them on the real host. They are examples and do not replace the proofs.

## Choices to review

- **V1 only counts and alerts.** It never blocks work. A cost that arrives late counts on the current
  day, and a cost that is recorded twice counts twice, which only makes an alert early.
- **V2 takes the state of each record, not totals.** With totals, one record counted twice could hide
  one that was never parsed.
- **V6 investigates a group without a review only at or above `investigate_at`.** Below it the group
  stays visible as unreviewed.
- **V7 never gives up a message that was not tried,** however often it was delivered.
- **V7 matches messages with writes by itself.** A stage names what each message carries and what each
  write saved. If the stage said "message 3 is saved", a mix-up in it could lose a log.

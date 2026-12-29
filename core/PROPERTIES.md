# What we promise to prove

This is the list for a person to review. A proof is only as good as its promise, so the question for
each row is: if this were true and nothing else, could we still lose data or miss an attack?

`contracts/DECISIONS.md` lists the decisions of stages that do not exist yet. This page covers the code
that does.

| Status | Meaning |
| --- | --- |
| Proved | The build fails if it stops being true |
| Stand-in | Plain Rust code decides, in `siem_contracts::testing`. It has tests and no proof |
| Not started | The decision is plain Rust inside a stage |

## Deleting raw logs (V2): proved

A raw object may be deleted exactly if all of these are true:

- It has a time to live, and at least that many days have passed since its newest record arrived.
- The list of states has as many entries as the object has records.
- Every record is parsed or discarded.

| Promise | Without it |
| --- | --- |
| It says "delete" only if the rule allows it | Logs are lost for good |
| It says "delete" whenever the rule allows it | A program that keeps everything would pass, and storage grows forever |
| It refuses a request only if the request is not valid | It could refuse everything, and nothing would be deleted |
| A request has only one meaning | One request could allow both answers |
| The bytes of the reply say what it decided | A right decision could be sent as the opposite |
| It always ends, and never crashes or overflows | The sweeper would stop |

The rule in the proof language is `MayDelete` in `raw_retention/specs/Lib.antt`.

An object without records may be deleted when its time is over. No stage writes such an object.

## Retry or give up (V7): proved

A stage says two things separately: what each message carries, and what its writes saved. The program
matches the two. For Ingest an item is the digest of a record, and for Parsers it is the ID of a raw
object.

| Outcome | Exactly if |
| --- | --- |
| Succeeded | A write with a receipt saved this very item |
| Given up | Not succeeded, and nobody can ever process it, or it was tried and has no attempts left |
| Retry | Everything else |

| Promise | Without it |
| --- | --- |
| Every message gets exactly one outcome, in order | A message could disappear, or get another one's outcome |
| "Succeeded" needs a receipt for this message's item | A log is lost if a stage mixes up its messages |
| A message whose item is unknown never succeeds | An empty name could match another empty name |
| A message that was not tried is never given up | A log could be set aside without a try |
| It refuses a request only if the request is not valid, and a request has only one meaning | It could refuse everything, and every message would be retried forever |
| It always ends, and never crashes or overflows | The stage would stop |

The rule in the proof language is `destination` in `batch_disposition/specs/Lib.antt`.
`batch_disposition/proofs/Meaning.antt` proves the second and fourth promise in words that do not follow
the program.

The proof trusts the stage on one point: an item is reported as saved only after the store confirmed the
write. For Ingest, the digests are taken before packing, so V3 has to promise that packing keeps every
record.

## Packing raw files (V3): stand-in

| Promise | Without it |
| --- | --- |
| Unpacking a packed file gives the same records in the same order | Logs are lost or mixed up |
| Unpacking gives records only for bytes that packing could have written | Damage could pass as data |
| Packing refuses only a batch that is too large | It could refuse everything, and the queue would fill up |

## Deleting temporary copies of large requests (V17): not started

A copy may be deleted exactly if it is marked as saved in a raw object and is at least 35 days old.

| Promise | Without it |
| --- | --- |
| It deletes only what the rule allows | A large log is lost if its message is delivered again |
| It deletes whatever the rule allows | Copies pile up |

## Splitting a batch (V18): not started

| Promise | Without it |
| --- | --- |
| Every record is in exactly one group, in order | A record is retried forever or stored twice |
| A group is within the size limit, unless it is one record that is too large by itself | Its raw file cannot be written |

## Accounting of parsed records (V19): not started

| Promise | Without it |
| --- | --- |
| Every record has events or one failure, never both and never neither | A log disappears without a trace |
| The counts match the lists | Trends and alarms show something that did not happen |

## What no proof here covers

- **The order of steps in a crash or between two processes**, such as a parser that updates an object
  while the sweeper deletes it. Tests that kill the program cover some of it.
- **Whether the facts are true.** Rust collects them. If it says that a pending record is parsed, a
  proved program allows the deletion.
- **Foreign code**: the database, compression, SHA-256 and the parser language.
- **Whether a parser understands a log.** Examples test that.

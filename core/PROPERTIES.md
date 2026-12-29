# What we promise to prove

This is the list for a person to review. A proof is only as good as its promise, so the question for
each row is: if this were true and nothing else, could we still lose data or miss an attack?

`contracts/DECISIONS.md` lists the decisions of stages that do not exist yet. This page covers the code
that does.

"Proved" means that the build fails if the promise stops being true.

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

## Packing raw files (V3): proved

| Promise | Without it |
| --- | --- |
| Unpacking a packed file gives the same records in the same order | Logs are lost or mixed up |
| Unpacking gives records only for bytes that packing could have written, and calls everything else damaged | Damage could pass as data |
| Two different lists of records never give the same bytes | One file could stand for two histories |
| Packing refuses only a batch whose packed form is 4 GiB or more | It could refuse everything, and the queue would fill up |

Compression and the digest of the stored file are outside of this proof. A test unpacks what was stored.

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
write. For Ingest, the digests are taken before packing, and V3 promises that packing keeps every record.

## Deleting temporary copies of large requests (V17): proved

A copy may be deleted exactly if both are true:

- The mark that Ingest wrote after saving the record in a raw file names this very copy.
- At least 35 whole days have passed since the end of the day on which the copy was written.

| Promise | Without it |
| --- | --- |
| It says "delete" only if the rule allows it | A large log is lost if its message is delivered again |
| It says "delete" whenever the rule allows it | Copies pile up |

35 is longer than any supported queue keeps a message. The number comes from `KEEP_INBOX_DAYS` in Ingest,
and the proof holds for any number.

## Splitting a batch (V18): proved

| Promise | Without it |
| --- | --- |
| The groups, one after the other, are exactly the records | A record is retried forever or stored twice |
| No group is empty | Ingest would write a file without records |
| A group is within the size limit, unless it is one record that is too large by itself | Its raw file cannot be written |
| A group ends only if the next record would not fit | One tiny file per record would pass, and storage gets slow and expensive |

## Accounting of parsed records (V19): proved

The parser worker hands on its output only if the program says "complete".

| Promise | Without it |
| --- | --- |
| "Complete" means that every record has events or one failure, never both and never neither | A log disappears without a trace |
| "Complete" means that no event or failure belongs to a record that does not exist | Events could point to nothing |
| "Complete" means that the number of events is the sum over the records | Trends and alarms show something that did not happen |
| It says "incomplete" only if one of these is false, or a list is out of order | Nothing would ever be handed on |

The worker says which records gave how many events. The number of events is counted from the list that is
handed on, so an event that gets lost in between is noticed. An event that is replaced by another is not.

## Which parser's events are in the table (V4): proved

A raw file can be parsed again by a newer parser. Each promotion has a higher number than the one before.

| Promise | Without it |
| --- | --- |
| The version in the table has the highest number of all that arrived | An old parser's events could come back |
| It is a version that arrived, or the one that was there | Events could point to a parser that never ran |
| Any order and any repetition of the same arrivals ends with the same version | A late or repeated message could change what people see |
| A version that arrived before is never added and never replaces anything | Every event would be there twice |
| Two parsers with the same number are reported, and change nothing | Which one wins would depend on chance |

The third promise needs that no two parsers have the same number. `Meaning.antt` proves all of them in
words that do not follow the program. Names are compared as bytes.

The proof trusts Storage on two points: it asks about the version that is in the table now, and "replace"
takes away the old rows in the same step. The table refuses a commit that is based on an older state, and
`local/crates/local-pipeline/tests/chaos/` tests both.

## From the sender to the parsers (V21): proved

This proof is about a protocol, and not about the Rust code. It follows one log, which can have several
messages and several raw files if the sender repeats the request or a worker retries. Each step needs an
earlier one:

| Step | Allowed only if |
| --- | --- |
| Send a message that names a waiting body | The body is there |
| Tell the sender that the log is safe | A message has the log |
| Write a raw file with the log | A message has the log |
| Give the raw file a status | The file is there |
| Tell the parsers of the raw file | It has a status |
| Finish a message, or mark its body for deletion | The parsers were told of a raw file with the log |
| Delete a waiting body | It is marked |

A worker may stop after any step, and any step may be repeated.

| Promise | Without it |
| --- | --- |
| At every moment, an acknowledged log is in a raw file that parsers were told of, or all its messages are still in the queue and every body they name is there | A log that the sender has forgotten is gone |
| A message is finished only if the log is in a raw file that parsers were told of | A log sits in a file that nobody reads |
| A body is deleted only if the same is true | A large log is lost |
| Parsers hear only of a raw file that has the log and a status | A parser would fail on a missing file, or could not note its progress |
| Raw files have only logs that were sent | Logs could appear from nowhere |

The protocol is in `ingest_trace/specs/Lib.antt`, and the promises are the theorems with `pub` in
`ingest_trace/proofs/Meaning.antt`.

It assumes that the queue keeps a message until it is finished, and that blob storage and the database keep
what they confirmed. It does not promise that a message is ever finished. It also leaves out the deletion of
raw files, because nothing marks a log as parsed yet. The chaos test fails if a raw file is deleted.

**The Rust code is tested against the protocol, not proved**, in the same way as for V20 below.

## Between the queue, Storage and the events table (V20): proved

This proof is about a protocol, and not about the Rust code. The protocol says what a worker may do with a
parsed raw file:

- Commit it, if a message asked for it and the table snapshot that the worker looked at has nothing as new.
- Announce it to later stages, if a snapshot has it.
- Finish its message, if a snapshot has something newer, or has this version and it was announced.

A worker may look at any snapshot, however old, and may stop anywhere. So the promises hold for any number
of workers, any crash, and messages that are late, repeated or out of order.

| Promise | Without it |
| --- | --- |
| A message is finished only if the table has its version or a newer one, now and from then on | Events are lost without a trace |
| If nothing newer is there, later stages heard of it before the message was finished | Detections would never look at some events |
| Later stages hear only of versions that the table had | Detections would look for events that are not there |
| The table never goes back to an older version, and never loses a raw file again | An old parser's events could come back |
| The table has only versions that a message asked for | Events could appear from nowhere |
| Once no message is left, the table has the newest version, and later stages heard of it | Storage could stop too early |
| What the table ends with depends only on what was sent, if no two parsers have the same number | Chance would decide what people see |

The protocol is in `commit_trace/specs/Lib.antt`, and the promises are the theorems with `pub` at the end of
`commit_trace/proofs/Meaning.antt`.

It assumes three things of other systems: the queue keeps a message until it is finished, a commit happens
completely or not at all, and the table refuses a commit that is not based on its newest snapshot.

**The Rust code is tested against the protocol, not proved.** The chaos test writes down every message,
commit and finish that took effect, and V20 checks that the protocol allows each step. The proof covers V20
itself: it accepts exactly the records that follow the protocol. The chaos test asks a stand-in for V20, and
`make check-core` compares that stand-in with the proved program.

The protocol does not promise that a message is ever finished. The chaos test checks that. It also does not
cover the tables for parse failures and counts.

## What no proof here covers

- **The other hand-overs between processes**: from a raw file to its parsed events, the counts and the parse
  failures, and the deletion of raw files. `make chaos` tests them with random errors, crashes,
  repeats and other orders at every call between two processes.
- **Whether the facts are true.** Rust collects them. If it says that a pending record is parsed, a
  proved program allows the deletion.
- **Foreign code**: the database, compression, SHA-256 and the parser language.
- **Whether a parser understands a log.** Examples test that.

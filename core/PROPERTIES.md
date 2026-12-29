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

## Retry or give up (V7): proved

A stage says two things separately: what each message carries, and what its writes saved. The program
matches the two. Only Storage asks it, and an item is the ID of a raw object. Ingest and Parsers do
not need it, because V22 and V23 decide it there.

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
write.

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

## Moving logs from the queue into raw files (V22): proved

Here the program is the stage itself, and not only a decision. It is written in Rattle, decides every step,
and calls the Rust service for everything outside: loading a log, saving a file, creating its status, telling
the parsers, counting, and marking waiting bodies. It notes a step only if the service confirmed it.

| Promise | Without it |
| --- | --- |
| "Succeeded" means that a file with this log was saved, then got its status, and was then announced and counted, and its waiting bodies were marked | A log is lost |
| That file is the packed form of whole records, and the log is one of them | A file could be announced that lacks the log |
| A file has logs of only one source | Logs would show up under another source |
| A file is within the size limit, unless it is one log that is too large by itself | It cannot be written |
| A step that failed, or whose outcome is not known, never counts as done | A message could be finished too early |
| Every loaded log is in a file that the program tries to save | A log would be retried without a try |
| A log is given up only if nobody can read it, or after 20 attempts of which this one was made | A log could be set aside without a try |

The rule for each step is its `requires` in `batcher/src/outside.rt`. A program that takes the steps in another
order does not build. `batcher/proofs/Meaning.antt` proves the first, second and last promise from these rules, in
words that do not follow the program.

**The proof trusts the service**: "done" has to mean that it is done, and the log that it loads has to be the
one in the message. It also trusts the code that reads and writes the messages between the two. The chaos
test checks the real service. The proof does not say that a file is as full as possible, or that a batch ever
ends. `make check-core` tests both with the finished program.

## Turning raw files into events (V23): proved

This program also runs its whole stage. It loads a raw file, unpacks it, gives its records to the parser, and
checks that each one is accounted for. Then it hands on the failures, after them the events, and then the counts.

| Promise | Without it |
| --- | --- |
| "Succeeded" means that all steps were confirmed for the raw file of this message, in this order | A raw file is never parsed |
| The parser gets all records of a whole file, as many as Ingest announced | Damage could pass as data, or logs would be missing |
| If the file is what V22 packed, these are the very records that went into it | Logs could be mixed up |
| Nothing is handed on unless every record gave events or one failure, never both and never neither | A log disappears without a trace |
| No event or failure belongs to a record that does not exist, and the number of events is the sum over the records | Events could point to nothing, and trends would be wrong |
| Failures are handed on before the events | Storage would see a file as parsed while its failures are missing |
| A message is given up only if nobody can read it, or after 20 attempts | A raw file could be set aside too early |

The steps are in `parse_worker/src/outside.rt`, and `parse_worker/proofs/Meaning.antt` has the promises. The third
one closes a gap: it says that what V22 packs is what V23 unpacks. Both use the format in `raw_files/`.

**The proof trusts the service**, as for V22. It loads the right file, gives the records to the right parser,
and what it saves is what it reported. An event that gets lost in the parser's output is noticed. An event that is
replaced by another is not. The proof does not say whether a damaged file is always refused. Tests with the finished
program do.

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

The Rust code is tested against the protocol, not proved, in the same way as for V20 below. The part between
the queue and the parsers is also proved in the program that runs it (V22).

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

- **The other hand-overs between processes**: how the counts and the parse failures get into their tables, and
  the deletion of raw files. `make chaos` tests them with random errors, crashes,
  repeats and other orders at every call between two processes.
- **Whether the facts are true.** Rust collects them. If it says that a pending record is parsed, a
  proved program allows the deletion.
- **One promise from the sender to the events table.** V21, V22, V23 and V20 each cover a part. That the parts fit
  together is not proved.
- **Foreign code**: the database, compression, SHA-256 and the parser language.
- **Whether a parser understands a log.** Examples test that.

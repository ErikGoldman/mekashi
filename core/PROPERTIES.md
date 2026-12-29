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
order does not build. `batcher/lemmas/Meaning.antt` proves the first, second and last promise from these rules, in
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

The steps are in `parse_worker/src/outside.rt`, and `parse_worker/lemmas/Meaning.antt` has the promises. The third
one closes a gap: it says that what V22 packs is what V23 unpacks. Both use the format in `raw_files/`.

**The proof trusts the service**, as for V22. It loads the right file, gives the records to the right parser,
and what it saves is what it reported. An event that gets lost in the parser's output is noticed. An event that is
replaced by another is not. The proof does not say whether a damaged file is always refused. Tests with the finished
program do.

## Putting events into the table (V25): proved

This program runs the stage that commits. It serves three tables: events, parse failures and counts. It asks what
the table has, commits what is newer in one step, asks again, and tells later stages. Only a look tells whether a
commit happened, so an unclear answer of the table cannot mislead it.

Each row belongs to a key. For events that is the raw file, and a version is the parser that made them. Each
promotion of a parser has a higher number. Failures and counts have only one version, so they are added once.

| Promise | Without it |
| --- | --- |
| "Succeeded" means that a look saw newer rows for this key in the table, or these very rows, and later stages heard of them | Events are lost, or no detection looks at them |
| A commit adds only rows for which the last look saw nothing, or something older | Every event would be there twice, or an old parser's events could come back |
| A commit never adds two versions for one key | Both would be in the table |
| Later stages hear only of rows that a look saw | Detections would look for events that are not there |
| Two parsers with the same number never replace each other | Chance would decide what people see |
| A message is given up only if nobody can read it, or after 20 attempts | Good data could be set aside too early |

The steps are in `committer/src/outside.rt`, and `committer/lemmas/Meaning.antt` has the promises.

**The proof trusts the service**, as for V22. A look has to give what the table has, and a commit has to fail if the
table has changed since the last look. The alarm for two parsers with one number comes from the service. That one
damaged file does not hold back others is tested with the finished program, not proved.

This replaces V4, which only chose between adding and replacing, and V7, which only chose between finishing and
retrying. No other stage asked them.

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
`ingest_trace/lemmas/Meaning.antt`.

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
`commit_trace/lemmas/Meaning.antt`.

It assumes three things of other systems: the queue keeps a message until it is finished, a commit happens
completely or not at all, and the table refuses a commit that is not based on its newest snapshot.

**The Rust code around it is tested against the protocol, not proved.** The program that decides the steps is
proved to keep to it (V24, V25). The chaos test writes down every message,
commit and finish that took effect, and V20 checks that the protocol allows each step. The proof covers V20
itself: it accepts exactly the records that follow the protocol. The chaos test asks a stand-in for V20, and
`make check-core` compares that stand-in with the proved program.

The protocol does not promise that a message is ever finished. The chaos test checks that. It also does not
cover the tables for parse failures and counts.

## From the sender to the events table (V24): proved

This joins V20 to V23 and V25. It follows one log through one history of steps, in which all workers may take
turns in any way. It has the rules of V21 and V20, and these for the parts between them:

| Step | Allowed only if |
| --- | --- |
| Save a raw file with the log | It is the packed form of whole records, and the log is one of them |
| Ask Storage to commit the events of a raw file | The bytes of the file were loaded, it is whole, and every record is accounted for |
| Finish the message about a raw file | Storage was asked |

**The promise:** at every moment, an acknowledged log is in one of these places:

1. In the queue of Ingest: no message about it is finished, and every body that a message names is there.
2. In a raw file that the parsers were told of, and the message about the file is not finished.
3. In a file that was parsed, and the message that asks Storage to commit its events is not finished.
4. In the events table. The table has this version of the file's events or a newer one, and the parser of the
   version in the table gave at least one event for this log, or one recorded failure. If the version is this
   one, later stages heard of it.

Without it, each part could keep its own promise while a log is lost between two of them.

The rules are in `end_to_end/specs/Lib.antt`, and the promise is the last theorem of `end_to_end/lemmas/Meaning.antt`.
Two more things are proved about the rules:

- **The three programs keep to them** (`Batcher.antt`, `ParseWorker.antt`, `Storage.antt`). Each step that one of
  them takes or tries is allowed, and so is finishing the message, whatever other workers did in between.
- **They can be met** (`Example.antt`). A log can go the whole way.

It assumes what its parts assume. For blob storage that is: a file keeps the bytes that were saved, and loading it
gives those bytes. For the table: each look gives what one of its snapshots has. The steps of the API and of the
cleanup are tested against the rules, not proved. A failure is recorded before Storage is asked for the events, but that it reaches its
table is not part of the promise.

## What no proof here covers

- **The other hand-overs between processes**: how the counts and the parse failures get into their tables, and
  the deletion of raw files. `make chaos` tests them with random errors, crashes,
  repeats and other orders at every call between two processes.
- **Whether the facts are true.** Rust collects them. If it says that a pending record is parsed, a
  proved program allows the deletion.
- **Foreign code**: the database, compression, SHA-256 and the parser language.
- **Whether a parser understands a log.** Examples test that.

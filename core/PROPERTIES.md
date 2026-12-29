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

## Packing raw files (V3): stand-in

| Promise | Without it |
| --- | --- |
| Unpacking a packed file gives the same records in the same order | Logs are lost or mixed up |
| Unpacking gives records only for bytes that packing could have written | Damage could pass as data |
| Packing refuses only a batch that is too large | It could refuse everything, and the queue would fill up |

## Retry or give up (V7): stand-in

| Promise | Without it |
| --- | --- |
| Every message gets exactly one outcome | A message could disappear |
| "Succeeded" needs a receipt that covers this message's record | A log is lost if a stage reports the wrong message as saved |
| Giving up needs a permanent failure, or a real try that was the last one | A log could be set aside without a try |
| A message that was not tried is always retried | The same |

Today a receipt only has to exist. Covering the record needs a change to the messages of V7.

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

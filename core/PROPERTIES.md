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
checks that each one is accounted for. Then it saves the failures and leaves a note about them, saves the events, tells Storage
of both files, and reports the counts.

| Promise | Without it |
| --- | --- |
| "Succeeded" means that all steps were confirmed for the raw file of this message, in this order | A raw file is never parsed |
| The parser gets all records of a whole file, as many as Ingest announced | Damage could pass as data, or logs would be missing |
| If the file is what V22 packed, these are the very records that went into it | Logs could be mixed up |
| Nothing is handed on unless every record gave events or one failure, never both and never neither | A log disappears without a trace |
| No event or failure belongs to a record that does not exist, and the number of events is the sum over the records | Events could point to nothing, and trends would be wrong |
| Storage is told only when the events and the failures are both saved, and the repairer has its note | The failures of a parsed file would be missing |
| A message is given up only if nobody can read it, or after 20 attempts | A raw file could be set aside too early |

The steps are in `parse_worker/src/outside.rt`, and `parse_worker/lemmas/Meaning.antt` has the promises. The third
one closes a gap: it says that what V22 packs is what V23 unpacks. Both use the format in `raw_files/`.

**The proof trusts the service**, as for V22. It loads the right file, gives the records to the right parser,
and what it saves is what it reported. An event that gets lost in the parser's output is noticed. An event that is
replaced by another is not. The proof does not say whether a damaged file is always refused. Tests with the finished
program do.

## Putting events into the table (V25): proved

This program runs the stage that commits, for every table that a stage writes. It asks what
the table has, commits what is newer in one step, asks again, and tells later stages, about all messages in one call. If a
commit can never work, it tries each half of the messages alone, and so finds the one that is damaged in few steps. Only a look tells whether a
commit happened, so an unclear answer of the table cannot mislead it.

Each row belongs to a key. For events that is the raw file, and a version is the parser that made them. Each
promotion of a parser has a higher number. Failures have the versions of their parser too. Counts have only one, so they are added once.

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
raw files, which V33 is about. So nothing proves that a batcher gives no new status to a file that is deleted right then. The status stays for 35
days after the deletion to prevent that, and `forced_orders.rs` in the chaos test forces that order.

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
completely or not at all, and the table refuses a commit that is not based on its newest snapshot. V26 and `catalog_seam`
prove the last two from something smaller.

**The Rust code around it is tested against the protocol, not proved.** The program that decides the steps is
proved to keep to it (V24, V25). The chaos test writes down every message,
commit and finish that took effect, and V20 checks that the protocol allows each step. The proof covers V20
itself: it accepts exactly the records that follow the protocol. The chaos test asks a stand-in for V20, and
`make check-core` compares that stand-in with the proved program.

The protocol does not promise that a message is ever finished. The chaos test checks that. It also does not
cover the tables for parse failures, which has its own seam below.

## How a table refuses a commit (V26): proved

Two committers can want to change the same table at the same moment. Everything about an Iceberg table is in one
metadata file. To commit, a worker writes a new metadata file, and asks the catalog to switch to it. The catalog
does so only if its current file is still the one that the new file was made from.

| Promise | Without it |
| --- | --- |
| If a commit takes effect, the table had exactly the commits that the committer had looked at | Two committers could add the same events, or an old parser's events could replace newer ones |
| A refused commit changes nothing | A message that is tried again would find half of its rows |
| No commit that anybody could see is lost, or changes its place | Events that later stages heard of could vanish |
| What a look gave stays one of the table's snapshots | The other proofs could not build on it |
| Such a commit does what V20 says of a commit | The proofs would not fit together |

They hold for any number of workers that stop at any time. The rules are in `table_commits/specs/Lib.antt`, and the
promises in `table_commits/lemmas/Meaning.antt`. `catalog_seam` has no
code, and puts this together with V20: whatever workers do at the catalog, the life of each raw file keeps to the protocol
of V20, and a look gives one of its snapshots. So V20, V24 and the seams for the other tables hold for the real table. It
needs only that a committer adds what V25 lets it add. A merge of files is a commit without any version, so it changes
nothing for them.

It assumes three things:

- The catalog compares and switches in one step. The local catalog does it with one SQL update. The one on AWS or
  GCP has to do the same.
- A metadata file never changes, and a new one has a new name.
- No two commits have the same number. Iceberg draws them at random from a very large range.

**The program that decides about each new metadata file is proved, and the next section is about it.** Our Rust code writes the
files and asks the catalog. That it does what the program said is tested: four workers race for the same rows in
`storage/crates/storage/tests/tables.rs`.

## What a commit writes (V40, V41, V42): proved

Storage has an Iceberg library of its own, `storage/crates/iceberg`. Before each commit, Rust tells the program `table_change`
which snapshot the caller saw, what the table has now, and how many files of each manifest leave. A manifest is a list of
data files.

| Promise | Without it |
| --- | --- |
| A metadata file is written only if the table is where the committer saw it, and the new snapshot has a number of its own | V26 assumes this of every worker |
| The table keeps exactly the files that nobody took out, each once | Events would vanish with a file, or come back |
| The rows afterwards are those before without the replaced ones, and the new ones. Each is there as often as it should be | A replay would lose the events of other raw files that share a file with it |
| So a commit does what `Committed` of `file_merging` says, and a merge what `Merged` says | The proof about merges would be about something else than what happens |
| Of the known metadata files, the newest 20 stay | A reader that has just learned a name would find no file |

Once 20 manifests have fewer than 2,000 files each, a commit writes them again as few large ones. Otherwise the list of them
would grow with every commit. The promises above hold for these commits too.

`row_search` (V41) decides which data files are searched for the rows that a commit replaces. Iceberg notes the least and the
greatest key of each file, and can shorten both. **If these notes are true, a file with a wanted row is searched**, so no old row of a
raw file stays. `merge_choice` (V42) chooses the files of a merge: small neighbours of one partition that together are not too
large, or none if there are too few.

For all three, a request has only one meaning, and the bytes of the reply say what was decided.

The proofs assume of Rust that:

- what it says about the table is what the metadata and the lists have, and the files that it says will leave are those that it takes out;
- it writes the rest of a file that leaves, and exactly the rows of the files that a merge replaces;
- a file that somebody else wrote has what its own end says, and its writer never changes it. Rust refuses a file with other columns,
  with more than one day or in another folder, and a batch whose files do not have the announced number of rows;
- it draws the numbers of snapshots at random, and writes the metadata before it asks the catalog.

**The encoding in JSON, Avro and Parquet is tested, not proved.** So are the days that a query leaves out. PyIceberg and DuckDB
read what our library wrote, and it reads and continues tables that PyIceberg wrote. Random changes are
compared with a simple list of rows. Crashes before and after the switch are in `storage/crates/iceberg/tests/library.rs`.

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
gives those bytes. For the table: each look gives what one of its snapshots has, which V26 proves too. The steps of the API and of the
cleanup are tested against the rules, not proved. A failure is saved before Storage is asked for the events. That it reaches its
table is the promise of `failures_seam`.

## The table of parse failures (`failures_seam`): proved

A raw file has rows in two tables: its events, and its failures. Both come from one version of a parser, and a newer
version replaces both. Two committers do that, and each can be late or stop.

| Promise | Without it |
| --- | --- |
| Once no message is left, both tables have what the same version made of the file | A log could be in neither table, because each has the result of another parser |
| At every moment, the failures are never of a newer version than the events | People would see a repaired log as lost, or the other way round |

The order makes this true: Storage asks for the failures of a version only once the events of that version are in the
table, and before it announces them. **Parsers used to send two messages, and this proof could not be made for that.** If a worker
stopped between the two, and an older worker finished the raw file, the tables could stay different.

For a short time, the events of a file can be visible while its failures are not. The proof assumes that Storage confirms an
announcement only after it has asked for the failures, and that no two parsers have one number (V5).

## Tables that only grow (`appended_rows`): proved

Signals, their entities, group reviews, counts and costs are single rows with a key. The program of V25 commits them too.

| Promise | Without it |
| --- | --- |
| A row is never in the table twice, however often it is asked for and however many committers there are | Counts, costs and signals would be too many |
| Once a message about a row is finished, the row is there | A signal could be missing without a trace |
| No row is there that nobody asked for | The same as for V20 |
| Once no message is left, a match of a rule that is on has the row of its signal and of each entity, each once | A case would point to a signal that nobody can look up |

The last one joins V28 with V25, from the events to the tables of signals. It assumes that Detection confirms "Storage was
told" only after it sent a message for every row.

`committer_seam` has the part that this shares with V24: each step that the committer takes keeps to the protocol of V20.
If two different rows had one key, the first would stay and the other would be dropped.

## Finding matches of the rules (V27): proved

The detector gets a message for each raw file whose events are in the table. For each rule, the Rust service brings
the events that the rule looks at together: one *group* for each window of time and, for example, each user. The
program decides what is a match.

| Promise | Without it |
| --- | --- |
| A match is real: an event completes it, and enough others came before that event in the same group. An event can do both, so a rule can ask for ten of one kind | People would look into attacks that did not happen |
| Every group with a match is found | An attack would go unnoticed |
| A message is finished only after everybody knows of each match: people if the rule is a mandatory alert, Scoring, and the table of signals | A crash or an error would hide an attack |
| Scoring hears only of signals that the table of signals was sent first | A case would name a signal that nobody can look up |
| People hear of all mandatory alerts of the message before anything else is done with it | A slow or broken later step would delay an alert |
| Scoring hears of a mandatory alert only after people did | Nobody would hear of an attack that a retry does not find again |

The rules are in `detector/specs/Lib.antt`, and what they mean in `detector/lemmas/Meaning.antt`.

The fourth promise came from the chaos test. A detector told Scoring and then stopped. Before the next one looked,
an event arrived late and changed the match, so the first signal was never stored. The last one came from it too:
an alert could not be sent, Scoring was told all the same, and the retry found another match.

**Tested, not proved:** that the Rust service reads the rule files correctly, brings whole groups in the order of
time, and says "done" only if a step is done.

## Between the events table and the detector (V28): proved

The events of one match can come in several raw files. Different workers commit them, in any order, and different
detectors handle their messages at the same time. A detector reads only the files that its messages name. It writes down what these have of
each group, and then adds it to a count that all detectors share. This joins V20 and V27.

**The promise:** when no message is left, neither for Storage nor for the detector, a group was reported to everybody who has to know if its
events that came after its rule was switched on have a match. People can save rules and switch them off at any time. A new rule does not
look at old events.

The reason is that one detector adds to the count last. All notes were written before that, so it finds them all, and the sum says that there
can be a match.

**A version of a rule never means two things.** Signal IDs have the version in them, so otherwise a new match could be
dropped as a repetition. Going back to an older form of a rule gives a new version, and a rule can only be switched off, not
deleted. This is in `detection_seam/lemmas/Versions.antt`.

The promise is about the group. The reported match is the one that the detector saw. It can differ from the match
that the table has in the end in two ways:

- An event that arrives late can join the match or complete it earlier. If a detector still reads the group then, there are two
  signals, because the ID of a signal is made from its events. Once a match was reported, nobody reads the group again, and
  the late event is in no signal.
- A newer parser can take events away. Then a signal can remain for a match that is not there any more. If others of
  the group are still enough for a match, nobody looks at them again, because the group is known already. The same happens if
  a newer parser moves an event to another time.

If the detector saw what the table has in the end, the reported match is exactly the one in the table.

**Not every group is read.** A detector reads the notes of a group only if V46 says that there can be a new match. The proof covers this
too. It needs this order: the files of the batch, then the rules, then the notes, then the counts, then the notes of everybody.

It assumes four things of the service. It reads the rules after the files and before it counts. If the rule is on
then, it writes down and counts each event that its file has of the group, before it looks at the sum. It can leave this out if it remembers
that the group was reported. It then brings every event that was
written down and is still in the table, unless V46
says otherwise. And it notes that a group is reported only after everybody was told. That a save replaces only the rule that it read, and counts the version up, is Rust code too, and
tested. The rules are in
`detection_seam/specs/Lib.antt`, and the promise in `detection_seam/lemmas/Meaning.antt`. That each detector message
is handled at some time is not proved. The chaos test checks it.

## Putting signals into groups and cases (V29): proved

A signal belongs to one group for each entity that it is about, such as an address or a user. A group covers one
day. A group whose score reaches 50 gets a case. This covers what the spec calls V16 and the ordering part of V10.

The score adds up points: 80 for each critical signal (the first 2 count), 50 for high (2), 20 for medium (3), 5
for low (4) and 1 for informational (5). It is cut off at 100, and halved if the entity is marked as common.

| Promise | Without it |
| --- | --- |
| The score is at most 100, and nothing overflows | A group could get no score or a wrong one |
| A new signal never lowers the score | An attacker could hide by causing more signals |
| One critical signal gives at least 80, unless the entity is common | The worst signals could wait |
| Low and informational signals alone give at most 25 | Noise would open cases |
| A group forgets only its least severe signals from the severe list | An attacker could push out the evidence |
| "Succeeded" means that the signal is a listed member of each of its groups, and that each group either has no case and is visible as not reviewed, or its case has the signal, all its members were connected and Investigation was told | A signal is lost |
| It calls two cases one only if both lead to the same case | Investigation would look at half of an attack |
| A step that failed, or whose outcome is not known, never counts as done | A message could be finished too early |
| If a review asked for a case, "succeeded" means that the group has one, whatever its score is | What a model found would come to nothing |
| It asks for no review of a group for which a review has asked for a case | One question would be paid twice |

The rules are in `scorer/specs/Lib.antt`, and what they mean is in `scorer/lemmas/Meaning.antt`.

**Please check the points.** The proof shows what follows from them, not that they are good.

## Many scorers and the same groups (V30): proved

Several scorers can change the same group or merge the same cases at once, and a message can come twice. This
covers V11 and the counting part of V10.

| Promise | Without it |
| --- | --- |
| A group counts no signal twice, even one that it no longer remembers | The score would be wrong |
| When no message is left, every signal of a group with a case is in that case | Evidence is lost |
| When no message is left, groups with a case that share a signal have the same case in the end | One attack would be investigated twice |
| Whoever follows the merges of a case always ends at the same one | Two people would work on two cases |
| A case is only merged into an older one, so merges never go in a circle | Following them would never end |
| When no request for a case is left, each group for which a review asked has one with all its signals | The same as above, for a group with a low score |

It assumes that the database changes a group only if nobody else did since the last look, and writes the
parent of a case only once. The rules are in `shared_groups/specs/Lib.antt`.

`scoring_seam` joins the two. In it each step of a scorer comes from the contracts of the program, and the rules of V30
follow, for any number of scorers. So the promises above hold for the program, as far as the services do what
`scoring_seam/lemmas/Runs.antt` and `Scorers.antt` say of them:

- an answer to a look or a question is right at that moment, and whatever a service confirms has happened,
- a group forgets only signals that were listed as members first,
- the members of a group are listed once for each message, so that "the third member" always means the same one,
- all groups of a new signal are named, and all cases of the groups that a signal is in are found.

Joining them showed a mistake in the Rust code. It read the limits of a group twice: before it listed what the group would
forget, and again before it added the signal. Had a person lowered the limits in between, a signal would have been forgotten
and not listed, and could have counted twice. Now they are read once. The tests of the crate `score` check the services.
They also run several of the finished programs at once, make calls fail at random and compare the outcome with a count of
their own.

## Reviewing weak groups (V6): proved

A group whose score is too low for a case waits for a review by a model. The program `group_reviewer` runs the whole
stage. It claims the group for five minutes, looks at it, asks the model, writes the review, and asks the scorer for a
case if the group needs one.

| Promise | Without it |
| --- | --- |
| A group is dismissed only if a model reviewed it and dismissed it | An attack would look harmless |
| A score that is high enough leads to a case without a model, whatever a model would say | A model could talk us out of it |
| A review asks the model at most once | One review could cost any amount |
| The model is asked only after the claim and the look | Two workers would pay for the same question, or it would be about nothing |
| A review ends only after it was written, and after the request for a case if one is needed | Nobody would see the verdict |
| A step that failed, or whose outcome is not known, never counts as done | A verdict could be lost |

`waiting_list` has no code. It proves what follows for a group when scorers and reviewers work at the same time. It holds for
the cases that wait for an investigation too, and for the crate that keeps both lists:

| Promise | Without it |
| --- | --- |
| When a group no longer waits, a review has looked at it since its last change | The signal that completes an attack would not be seen |
| Two claims of one group are at least five minutes apart | A busy group would cost a question for each signal |
| A signal that comes during a review leads to another review | The same as in the first row |

`waiting_seam` joins the two packages. In it each step of a worker comes from the contracts of the program, and the rules
of `waiting_list` follow. So for any number of reviewers and investigators, stopped anywhere:

**When a group or a case no longer waits, a worker looked at it after its last change, and then did everything that its
own program proves for one that is done.**

It assumes three things of the outside. A write to a note fails if the note has a newer version than the worker saw. The
clock of the database, which deletes an old note, agrees with that of the worker. And whoever changes a group or a case
asks for the worker after the change, not before. Tests check these.

A paid question without a usable answer leaves the group as not reviewed until it changes. That costs less than asking
again, and hides nothing. If no model is assigned or all are down, nothing was paid, and the group is tried again after five
minutes.

**Please check the question** in `score/crates/score/src/review_question.rs`. No proof says that a model answers well.

## Investigating cases (V12): proved

The program `investigator` runs the whole stage. It claims a case for an hour, asks a model what to do next, runs the
queries that the model wants, and saves a report.

| Promise | Without it |
| --- | --- |
| In a saved report, every claim names at least one result, and all of those were saved in this investigation | A model could make up a cause, and nobody could check it |
| A report that says "root cause found" names one | People would stop looking |
| Nothing is paid before the money for it is set aside within the limit of the case | A model that never stops asking could cost any amount |
| If the outcome of a question or query is not known, it counts as paid in full | A case could cost more than its limit after errors |
| At most 12 questions | One investigation could run for hours |
| An investigation ends only after its report was saved, filed in the history, and told to people, or if the case needs none because it was merged into another or a person closed it | Nobody would hear of the case |
| A step that failed, or whose outcome is not known, never counts as done | A report could be lost |

`case_spending` has no code. It proves what follows when several investigations of one case run at once, or stop
anywhere: **all of them together never pay more than the limit of the case.** `waiting_list`, from the part above, proves
that no change of a case is missed and that a case is claimed at most once an hour.

`waiting_seam` and `spending_seam` join them to the program. Each step comes from its contracts, and also covers a write
that happened although nobody heard of it. Both assume that a write to a record fails if the record has a newer version
than the program saw. The second also trusts Rust that a reported cost is not less than what was paid, and that no question
costs more than was set aside for it, which the model gateway enforces.

The first version of this proof had a gap, and a random test found it: money for a question with an unknown outcome was
given back. The rule now says that it is spent.

**Please check** the limits of $5, $1, $0.10, 12 questions and one hour, and the question in
`investigate/crates/investigate/src/question.rs`. No proof says that a claim is true, only that it can be checked.

## Closing cases (V34): proved

The program `case_status` decides whether a case is closed. A person's verdict closes it, and new signals open it again.

| Promise | Without it |
| --- | --- |
| While a case is closed, somebody gave a verdict who had seen every signal that was ever named for it | An attack could go on in a case that nobody looks at any more |
| A verdict about an older state of the case closes nothing | A person would close signals that arrived while they were reading |
| Each new signal opens the case and counts as a change | The same |
| Signals that the case already had change nothing | Repeated messages would open closed cases again and again |

The first promise holds for any order of requests and verdicts, also if they are repeated. It assumes that the database
changes a record only if nobody else did since it was read, and that the page shows the signals that belong to the number
in the verdict. The page reads the number first, so it can only show more. No proof covers either. The tests of the crate
`score` and the chaos test check them.

"Seen" means that the page had them. No proof says that the person looked.

## Who may use the page (V38): proved

The program `session_check` decides about every request of a browser. It passes only with a session of an enabled account
that started less than 12 hours ago and was used in the last hour. A request that can change something must also come from
our own page. If the person came from an identity provider, that must have confirmed them lately, and our settings must
still let them in.

| Promise | Without it |
| --- | --- |
| Nothing passes without a session of an enabled account, within both limits | A stolen or forgotten session would work for ever |
| Whoever comes from a provider passes only while our settings let them in, and at most an hour after the provider last confirmed them. If it is silent, at most 130 minutes | Somebody who has left the organization would stay in |
| Only an admin gets to what is for admins | An analyst could change settings or let others in |
| No other page can change anything, also with the session of a person | A page that somebody visits could change settings in their name |
| Once all sessions of an account were ended, none of them ever passes again, also if the account is enabled again | A thief would be back as soon as the account is |
| Whoever proved who they are just before the account was disabled gets a session that is over from the start | The last sign-in would slip through |

The fourth row counts on browsers, which say from which page a request comes. The last two hold for any order of sign-ins and
changes. They assume that the database changes an account only if nobody else did since it was read. That the provider is
really asked, that its answer is noted, and who counts as an admin is tested and not proved. **Please check** the limits: the
spec gives none.

## Codes that work once (V39): proved

The program `one_time_code` decides about the way back from an identity provider, and about links for the first account and
for a new password.

| Promise | Without it |
| --- | --- |
| Nobody gets in with a code that was used before or is too old, however many try at once | Somebody who sees the address of the browser later could sign in with it |
| Only the right one can use it, for example the browser that started the sign-in | A stranger could sign a person in to the account of the stranger |

It assumes that Rust notes the use first, and lets nobody in if the note fails. No proof covers cryptography, HTTP or what an
identity provider says. The crate `sign-in` tests those.

## Choosing a model (V8): proved

| Promise | Without it |
| --- | --- |
| A model that is disabled is never chosen | A person could not stop it |
| A model that may not receive log content is chosen only to draft the payload of a channel | Logs of customers would leave |
| A model is chosen only if it can do what the task needs, and the question fits | The call would fail after it was paid |
| The call cannot cost more than the caller allows, at the registered prices | One call could cost any amount |
| The first good model is chosen, in the order of the assignment | The cheaper or better one would stand idle |
| If it chooses none, none was good, and it gives the right reason | It could refuse everything |

The cost is that of the most tokens that the call can use. Rust counts at least one token for each byte of the question, so it is
too high rather than too low.

## Noticing that logs stop (V13): proved

A person lists who should send logs: a machine, or any log of a source. A check runs again and again, and compares
the last arrival with the limit of that sender. It decides exactly this:

- A retired sender is not silent.
- A silence begins once nothing arrived for as long as the limit.
- It goes on until something arrives after the moment at which it was noticed, and at least until its
  signal was sent.

| Promise | Without it |
| --- | --- |
| Two signals about one sender are about two silences, with an arrival after the first one was noticed | People get a stream of signals and stop reading them |
| A silence is noticed at the first check after the limit | A machine that an attacker switched off would go unnoticed |
| A silence is kept until its signal was sent, even if logs arrive again | A crash at the wrong moment would lose it |
| A sender that is not silent, or that is retired, gets no signal | False alarms |
| It refuses a request only if the request is not valid, and the bytes of the reply say what it decided | A right decision could be read as another one |

**"Now" is the time up to which the logs are known**, and not what the clock says. Logs that arrived later can still be on their
way to the detector. Rust finds that time in the notes of each step, and it is the clock's if nothing is on its way. So "nothing
arrived for as long as the limit" is about logs that the check can know, and "noticed" is a point in that time too. The
proof holds for any `now`, also one that goes back. That Rust chooses the right one is tested, not proved.

The first promise is about a sender that is not retired in between, and whose last arrival never moves back.
Rust therefore reads the note before the last arrival. In the other order, two checks at once could tell of the same silence
twice.
The rule is `decide` in `silence_check/specs/Lib.antt`, and what it means is in `silence_check/lemmas/Meaning.antt`.

The proof covers what is decided and noted. The Rust service stores the note before it sends the signal, and
that is tested. `findings_seam` below proves what follows from it. Something must also run the check, and nothing in the
proof says that it does.

## Counting what is spent (V1): proved

A budget is an amount for a day, a month or both, and a list of percents at which people want to hear of it. Days and
months are in UTC. V1 adds one cost to the totals of one budget and says which alerts go out.

| Promise | Without it |
| --- | --- |
| An alert names a percent that was really reached, and that somebody asked for | False alarms |
| Of all percents that are reached, the highest one is told, unless it was told already | People would hear too late, or of 50% after 100% |
| A total covers every cost that was counted, and a new day or month starts at zero | The totals would be wrong |
| Many counters can work at once and stop at any point. Whatever the stored totals call told was really sent | An alert is lost |
| Within a day and a month, the percent that was told only rises | The same alert comes again and again |

Counters agree by changing the stored totals only if nobody else did, and they send the alert before they store the
totals. So a counter that stops in between can cause a second alert with the same ID, and a cost can count twice. Both
make an alert early or repeat it, and neither loses one.

The rule is in `spend_counter/specs/Lib.antt`, and what it means is in `spend_counter/lemmas/`. That the Rust service
sends before it stores is tested, not proved.

## Telling people (V31): proved

The alerter runs the stage that sends each alert to every enabled channel.

| Promise | Without it |
| --- | --- |
| The queue drops an alert as sent only if every channel that was enabled accepted it | Somebody never hears of an attack |
| An alert without any enabled channel never counts as sent. After 20 tries it waits for a person | It would vanish |
| A channel that fails holds nobody else back | One broken webhook would silence all of them |
| In one delivery, no channel that confirmed an alert gets it again | People get it many times |
| A receipt is written only after the channel accepted the alert | A later delivery would leave the channel out |

The first and the last promise hold over any number of deliveries, by any number of processes that stop at any point.
A channel still gets an alert twice if the process stops between the post and the receipt. A webhook has no way to
prevent that, but both posts have the same alert ID.

The steps are in `alerter/src/outside.rt`. What they mean is in `alerter/lemmas/Meaning.antt`, and
`alerter/lemmas/Channels.antt` has the promises over many deliveries. "Accepted" is what the server of the channel
says. Whether a person reads it is another matter.

## Letting a parser go live (V5): proved

The promotion flow in `parsers/` runs the checks and asks this program.

| Promise | Without it |
| --- | --- |
| A parser goes live only if every required check has a result, and none failed | A broken parser would lose logs |
| A check that is missing counts as failed, and so does an empty list of required checks | A check that crashed would let everything through |
| The new number is one more than the last, and none is given after the largest | Storage could not tell which events are newer |

`parser_promotion/lemmas/History.antt` carries this over any number of promotions and rollbacks: every parser that was
ever live came with the installation or passed every required check, and the active one has the highest number.

That proof assumes three things about Rust, and tests check them: the results are those of the parser that goes live,
the active parser is replaced only if it is still the one that the checks looked at, and a rollback takes a version
that was live before. It does not say that the checks are good enough. They are listed in `parsers/DECISIONS.md`.

## Noticing slow attacks (V36): proved

An attacker who does something small every few days stays below every other limit. So a search looks once a day for
anything with many weak signals in the last 30 days. For each one it decides exactly this:

- An earlier finding whose signal was not sent is told first.
- Otherwise there is a new finding if there are at least 5 weak signals from at least 3 rules, a person did not mark
  the entity as common, and the last finding about it is at least 7 days old.

| Promise | Without it |
| --- | --- |
| Two findings about one entity are at least the pause apart, however often somebody looks | People get the same signal every day |
| Enough signals about an entity that is not common are always found, except during the pause | The attack stays unseen |
| A common entity is never found | The shared address of an office would come up each week |
| A finding is kept until its signal was sent, even if the weak signals are too old by then | A crash at the wrong moment would lose it |
| It refuses a request only if the request is not valid, and the bytes of the reply say what it decided | A right decision could be read as another one |

The rule is `decide` in `slow_attack/specs/Lib.antt`, and what it means is in `slow_attack/lemmas/Meaning.antt`.
The pause, and that a finding is told, are in the library `findings`, which the next check uses too.

The caller sends the numbers 5, 3 and 7 days with each request, and the proof holds for any. The proof covers what is
decided and noted. The query that counts the signals, and that a note is stored before its signal is sent, are tested,
not proved. **Please check** the three numbers. The spec calls them starting proposals.

## Noticing a sudden change in volume (V37): proved

If a source breaks, its logs often become fewer before anybody notices. So a check compares the last hour with the same
hour of each of the last 7 days, every 10 minutes. It decides exactly this:

- An earlier finding whose signal was not sent is told first.
- There is a drop if on each of the days there were more than 3 times as many logs as now, and at least 100.
- There is a surge if there are more than 3 times as many logs as on each of the days, and at least 100.
- There is no new finding for a source that was not known on all 7 days, or that had one in the last 24 hours.

| Promise | Without it |
| --- | --- |
| A drop is below every single day, and a surge above every one | Each quiet weekend would be a drop |
| A source that was busy each day and now sends nothing has a drop, and a drop is found unless it is in the pause or an earlier finding waits | The most important case would be missed |
| Nothing is a drop and a surge at once | People would hear the opposite of what happened |
| A new source is left alone | Its first days would all be surges |
| Two findings about one source are at least the pause apart, and each is kept until its signal was sent | A stream of signals, or none after a crash |
| It refuses a request only if the request is not valid, and the bytes of the reply say what it decided | A right decision could be read as another one |

The rule is `decide` in `volume_check/specs/Lib.antt`, and what it means is in `volume_check/lemmas/Meaning.antt`. The
query that counts the logs is tested, not proved. **Please check** the numbers: 1 hour, 7 days, 3 times, 100 logs and
24 hours. The spec gives none.

## Finding machines that are never up to date (V43): proved

A machine can send all of its logs and still never be up to date: its clock or time zone is wrong, it sends more slowly
than it writes, or it collects logs and sends them at night. Rules about the last minutes then never see it. A machine
that was offline is late too, but it catches up, and nobody has to do anything.

For each hour in which a machine sent something, the pipeline finds how old the newest log was when it arrived: the gap.

| What holds | What it prevents |
|---|---|
| A machine with one gap below the limit is never flagged | A machine that was offline is reported although it has caught up |
| A machine that sent something in fewer hours than wanted is never flagged | One late batch makes a report |
| A machine whose last gap is clearly smaller than the first is never called "falls behind" or "varies" | One that catches up right now is reported |
| A machine whose gaps are all too large, in enough hours, always gets an answer that says so | A machine that nobody can watch stays unnoticed |
| If all gaps are the same, the answer is "always the same gap" | A wrong time zone looks like a slow machine, and people repair the wrong thing |
| It refuses a request only if the request is not valid, and the bytes of the reply say what it decided | A right decision could be read as another one |

The rule is `decide` in `lateness_check/specs/Lib.antt`, and what it means is in `lateness_check/lemmas/Meaning.antt`. The
query that finds the gaps is tested, not proved. **Please check** the numbers: a limit of 1 hour, which each source can
change, 3 hours with logs, a difference of 10 minutes that counts as "about the same", the last day or else the last 3
days, and one alert for each source in 24 hours. The spec gives none.

## How many copies of a program run (V44): proved

Every 15 seconds the pipeline looks at each queue: how much waits, and how much somebody has taken. Then it decides how many copies
of the program should run. Nobody has to know how long a piece of work takes. If more waits than all copies have in their hands,
there are too few, and the number doubles.

| What holds | What it prevents |
|---|---|
| If there is work, at least one copy is wanted | Logs wait forever for a program that nobody starts |
| As long as something waits, the number never gets smaller | Copies stop in the middle of a burst |
| If more waits than is in work, and all copies have started, the number grows until the limit | A burst is worked off by one copy |
| While copies are still starting, the number does not grow | A slow start looks like too few copies, and hundreds too many start |
| It is never above the limit | Two programs write to one table |
| Without work, after enough calm, each look wants fewer copies until there are none | A bill for programs that do nothing |
| Without work none is started | The same |
| It refuses a request only if the request is not valid, and the bytes of the reply say what it decided | A right decision could be read as another one |

The rule is `decide` in `copies_wanted/specs/Lib.antt`, and what it means is in `copies_wanted/lemmas/Meaning.antt`. A program with
several queues gets the largest of the answers, which is tested and not proved, as is how long it was calm. **Please check** the
numbers: a quarter fewer after a minute of calm, and none after 10 minutes. The spec gives none.

## Pausing at the spending limit (V45): proved

A person can set an amount for a day, for everything together. Once it is spent, only those parts go on that store logs or tell
people something. Without a limit nothing ever pauses.

| What holds | What it prevents |
|---|---|
| Without a limit, or below it, nothing pauses | Detection stops although nobody asked for that |
| If as much was spent today as the limit, the work pauses | The bill goes on |
| On a new day nothing is paused, whatever was spent before | A pause that nobody ends |
| It refuses a request only if the request is not valid, and the bytes of the reply say what it decided | A right decision could be read as another one |

The rule is `decide` in `spending_limit/specs/Lib.antt`, and what it means is in `spending_limit/lemmas/Meaning.antt`. That the parts
follow the answer is tested, not proved. Days are in UTC. As in V1, a cost whose clock is ahead counts for today.

## Which groups the detector reads (V46): proved

For a rule that counts, such as "10 failed logins from one address", all detectors add up how many events each group has.
A detector gets the sum with its own events in it, and this program says whether it has to read the events themselves.

| What holds | What it prevents |
|---|---|
| It skips a group only if a match of it was reported already, or if too few of its events were counted | An attack that nobody sees |
| It reads a group that has enough events and was not reported | The same |
| It refuses a request only if the request is not valid, and the bytes of the reply say what it decided | A right decision could be read as another one |

The rule is `decide` in `look_check/specs/Lib.antt`, and what it means is in `look_check/lemmas/Meaning.antt`. V28 joins it with the
table. A count can be too high, because a message can come twice. Then a group is read for nothing. It is never too low.

## The short list of commits (V47): proved

A table lists what each commit brought, and every commit writes this list again. So it has only the newest 5 commits. Before a
commit leaves the list, the committer writes a note for each of its raw files into the key-value store, with the version that the
table got. `short_list` has no code, and covers any number of committers that stop anywhere.

| Promise | Without it |
| --- | --- |
| The list and the notes together say which version of a raw file the table has | Events would be there twice, or an old parser's events could come back |
| That also holds if others commit and shorten the list between reading the two. The look then says what the table had at one moment | The same, but only under load |

It needs two rules, which Rust keeps and tests check: a commit leaves the list only after all its notes are written, and a
note is replaced only by one about a newer version. **The list must be read before the notes**, and the store must give the newest note.
`short_list/lemmas/Example.antt` shows a history that keeps to the rules. That V20 and V26 may use such a look instead of the whole
list follows from the promises, but no program checks this last step.

## From a finding to its signal (`findings_seam`): proved

The checks for silent senders, volume and slow attacks (V13, V36, V37) write a note about what they found, send the signal,
and then note that it was sent. `findings_seam` has no code, and covers any number of checks at once that stop anywhere.

| Promise | Without it |
| --- | --- |
| A finding that was ever noted has its signal, or the note still says that it waits, unless a person retired the sender | A check that stops in between would lose it |
| While it waits, the next look tells it, whatever that sees | It could wait forever |
| No signal is sent that nobody found | False alarms |
| Once nothing waits and no message is left, each row of its signal is in the tables exactly once | A case would point to a signal that nobody can look up |

It assumes that the database changes a note only if it is still the one that the check read, and that Rust notes "sent" only
after every message was sent. **If a person retires a sender at the wrong moment, the signal about its silence is dropped.**

## Which files a query reads (V14): proved

The value index lists the addresses, hosts and users in each file of events. A query about one of them asks the index
about each file, and reads every file except those that the index has and that have nothing about it.

| Promise | Without it |
| --- | --- |
| If the index is right about the files that it calls empty, a query finds the same rows as one that reads every file | An investigation would miss events, and nobody would see it |
| A file that the index does not have is always read | New events would be invisible until the index has them |
| It refuses a request only if the request is not valid, and the bytes of the reply say what it decided | A right decision could be read as another one |

The rule is `choose` in `query_route/specs/Lib.antt`, and what it means is in `query_route/lemmas/Meaning.antt`.

The proof assumes that the index is right. It is filled by Rust, and tests check it. Two facts keep it right: a file of
events never changes, and one row of the index has everything about its file, so half an entry cannot exist. The query
learns the files of the table once, before it asks the index, so the answer is about the same files.

## A search that many share (V48): proved

If a search for a value has to read very much, many searchers copy the events with that value into a few files, and the query reads only
these. V48 is in `query_route/lemmas/Meaning.antt` and has no code.

| Promise | Without it |
| --- | --- |
| The query finds the same rows in the copies as in the files themselves | A large search would give another answer than a small one |

It assumes that each file is in one of the tasks, and that the query waits until all of them are done. Tests check both.

## Deleting the files that a merge replaced (V49): proved

A merge makes one file of many, and the old ones only cost money. But the detector reads the very files that its messages name, and it can be
days behind. `replaced_files` has no code, and covers the steps of all processes in any order.

| Promise | Without it |
| --- | --- |
| The table never names a deleted file, whatever happens later | Every search of that day would fail |
| The detector was finished with each deleted file that a message names | Nobody would hear of an attack in it |

It assumes that each file gets into the table only once, which follows from V25 and V47, and that only files of the table are replaced. The look
at the table can be old, because a file that left never comes back. That a search is over after two days is not proved, and neither is the
slower cleanup of what crashes leave behind. That waits for 35 days, which is longer than any message.

## Searching only some days: proved

A search about the last 24 hours should not read the files of a year. But an event can have copies on different days, when a
newer parser found another time in the same log, and only the best copy counts. `search_by_day` has no code. Its promises are:

| Promise | Without it |
| --- | --- |
| A query that reads only the files of its days, and leaves out the listed copies, finds the same rows as one that reads everything | An event would be missing, or be there twice |
| The list has only copies that nobody may see | An event would be missing |
| If all copies of every event are on the same day, no list is needed | The search would need the list for ordinary logs too |

The rules are in `search_by_day/specs/Lib.antt`, and what they mean is in `search_by_day/lemmas/Meaning.antt`.

The proof is about a list that was made from the table as it is. The job makes it once an hour, so **a copy that became outdated in
the last hour can still be found on its old day**. The other way round, if a better copy goes away, the event can be missing for that hour.
That takes a log in two raw files with two different times, of which only one is read again. That the statement of the job says the same as the rule is tested, with random
copies, not proved.

## Merging files of a table: proved

Every commit adds small files, so Storage makes one file of many. `file_merging` has no code. It covers any order of
commits, replays and merges:

**However often files are merged, every query finds the same rows as if nobody had ever merged, now and after any later
commit.**

This needs one rule: a merge writes every row that it read, also the copies that `events_current` hides. The spec
says that a merge removes such copies. `file_merging/lemmas/Example.antt` shows why that loses events. One event can
be in two raw files, because a crash made Ingest write it twice. If a merge drops the copy of file 2, and file 1 is then
read again by a parser that makes no event of it, the event is gone. Copies are rare, so keeping them costs little.
**Please confirm** this change of the spec.

The proof assumes that a merge and a commit cannot both land on the same state of the table. `table_commits` proves that
of the catalog's one safe step. That Rust writes the rows that it read is tested, not proved. To the committers a merge
is a commit with nothing in it. The chaos test lets workers rewrite files between all other commits, and checks that no event is lost or doubled.
Several merges in one commit are the same as one after the other, because no file is in two of them.

## Repairing parsers (V35): proved

The program `parser_repairer` runs the whole stage. When a parser cannot read some logs, it asks a model for another
one, and a second model reviews what passed the checks. Then V5 decides whether it goes live, or a person does. In the end
the program sees to it that the old logs are read again.

| Promise | Without it |
| --- | --- |
| Only a proposal that passed all checks goes live or is kept for a person | A model could break a parser that worked |
| A proposal goes live by itself only if the reviewer agreed to this very proposal, with at least the confidence that the setting asks for | A parser that nobody is sure of could replace one that worked |
| At most 4 questions to the author and 4 to the reviewer for one repair, and at most one repair of a source in 30 minutes | A sender of nonsense could make a model work all day |
| A source is done only if a newer parser is live, the old logs were sent to it, and people were told | The logs from before the repair would stay unread, and nobody would know that AI changed a parser |
| The repairer gives up only if a parser waits for a person, or if the author saw no repair or had all its tries, and only after people were told | Logs could stay unread in silence |
| A step that failed, or whose outcome is not known, never counts as done | The same |

`repair_seam` has no code. It joins the parse worker and any number of repairers, while people promote parsers:

**Once a parse worker hands on that a parser cannot read a file, either a note in the database says so, or a newer
parser reads the file or will.**

Two things make this true. The worker writes the note first, and then looks whether its parser is still live. If not, it
hands on nothing and reads the file again. The repairer takes out of the note only the parsers before the one that got
the files.

Each step of a worker or a repairer comes from the contracts of V23 and V35, so the two programs and this result belong
together. When a worker is about to count a file as done, all of it holds already.

The proof assumes what the services do, and `lemmas/Programs.antt` lists it: the status of a file names the parser before
that parser reads it, a worker confirms failures only if its parser is still live after the note, a replay goes to a parser
that is live, and the database changes a record only if nobody else did since it was read. A parser must also give the same
result for the same file. The tests of the crate `parsers` and the chaos test check that: in the end, each unread file was
tried by the parser that is live.

**Please check** the limits of 4 questions to each model, $1 for each and 30 minutes, and the questions in
`question.rs` and `review.rs` of `parsers/crates/parsers/src/repair`. No proof says that the reviewer is right, or that it is
another model: the gateway sees to that, and tests check it. No proof says that a new parser understands the logs. The checks of V5
compare it with the old one, and the model has to say in advance what it expects of each sample.

## Noting which logs are finished (V32), and deleting their raw file (V33): proved

V2 deletes a raw file once every record is parsed or discarded. V32 decides what is noted about the records. Parsers
ask it twice for each version of a parser: with nothing parsed before they hand on anything of that version, and with
the real result once Storage has the events in the table.

| Promise of V32 | Without it |
| --- | --- |
| The result of an older parser never replaces the note about a newer one | A record that the newer parser cannot read would count as finished |
| A record is noted as parsed only if this parser gave events for it | Its log could be deleted unread |
| A discarded record stays discarded | A person would have to decide again |
| Nothing is written once the deletion started | A new parser could hand on a result about a file that is gone |

V33 `deletion_seam` has no code. It joins V32, V2 and the protocol between Storage and the table (V20):

**From the moment a raw file is deleted, and forever after, the events table has events of each of its records, except
of those that a person gave up.**

This holds however late, often or mixed up the messages come, and wherever a process stops. The first of the two notes
is what makes it true. Without it, a file could be deleted while a newer parser is on its way that cannot read a
record. Its result would then replace the events, and nobody could parse the log again.

The proof assumes four things about Rust, and tests check them:

- The status is replaced only if it is still the one that the program was asked about.
- Parsers send nothing to Storage before the first note, and nothing if V32 said that the file is gone.
- What a parser made of a file depends only on the file and the version of the parser.
- Two parsers never have the same version number. V5 proves that for promotions.

A person can give up a log that no parser could read. V33 has that step and allows it at any time. Rust changes the note
only if it is still about the parser whose failure the person saw. The chaos test gives up logs between all other steps,
and checks that no other log is missing.

## What no proof here covers

- **That the Rust code between two processes does what the seams assume of it.** Each seam lists that. `make chaos` tests
  it with random errors, crashes, repeats and other orders at every call between two processes.
- **Whether the facts are true.** Rust collects them. If it says that Storage has the events of a record and that
  is wrong, a proved program allows the deletion.
- **Foreign code**: the database, compression, SHA-256 and the parser language.
- **Whether a parser understands a log.** Examples test that.

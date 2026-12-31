# Parsers: decisions

- **Every record becomes events or a failure.** A program that returns no events has failed, because
  otherwise a log could vanish without anyone noticing.
- **A source without a parser, or with one that does not compile, gets failures** instead of retries.
  Its raw data stays, and a later parser can read it. Its `parser_id` is then `none`.
- **A damaged setting stops the parsing of its source.** Events with missing entities would look
  complete, and nobody would notice that signals no longer group.
- **A new parser is used for the next raw object.** The worker reads `ActiveParser` each time and keeps
  only the compiled program.
- **The fingerprint of a failure ignores numbers from the log**, so 1,000 records that break in the same
  way are one problem to repair. The place in the program is part of it.
- **One message announces the events and the failures of a raw file.** With two, a worker could stop in between, and the
  two tables could end with what different parsers made of the file.
- **The proved program `core/parse_worker` runs the worker.** It hands on nothing unless every record is
  accounted for. It takes one batch at a time, and there is no second version in Rust.
- **The parse worker notes that all records are waiting before it hands anything on**, and hands on nothing if the
  raw file is about to be deleted. Otherwise a file could go while a newer parser is on its way that cannot read it.
- **A record is marked as parsed only once Storage says that its events are in the table.** Storage sends the
  `ParsedBatch` back then. The proved program V32 decides what to write into the `RawObjectStatus`.
- **A parser goes live only after every check in `promotion/mod.rs`.** The proved program V5 decides, and refuses if a
  result is missing.

  | Check | Fails if |
  | --- | --- |
  | compiles | It does not |
  | old tests, new tests | A test expects something else. New parsers may give more fields |
  | reads something | No test and no recent record gives an event. Otherwise all other checks pass on a source without logs |
  | no silent loss | `core/parse_worker` does not finish each of the 20 newest raw files of the last week |
  | nothing left out | AI wrote the parser, and a word of a log that no parser could read before is in none of its events. Words that the program contains and parts of times may be missing. A person only sees what is missing |
  | recent records | A record that the active parser reads fails |
  | event counts | The number of events moves by more than 10% |
  | fields | An OCSF field or a group field is gone from more than 5 of 100 events. `unmapped` does not count, because better parsers move fields out of it |

- **The last three compare only records that both parsers read.** So a repair is not refused because it reads more.
- **A test can be added and never changed or removed**, and the page keeps one only after it has shown the events.
- **Tests are saved before the parser goes live.** If somebody else is faster, the tests stay and bind the next one.
- **A rollback asks for no checks.** It must work at once when a parser goes wrong. The version gets a new number, so
  its events replace those of the wrong parser.
- **Logs that no parser could read are read again after each promotion**, of a person or of AI. All other old raw files
  are read again only if a person asks for a replay. Both go through the same queue and stage as new files.
- **Every program runs in the sandbox**, not only those that AI wrote. There is one way to run a parser, and every log is
  untrusted.
- **A sandbox that does not start is no fault of the program.** The batch is retried. Otherwise an error of the machine
  would turn into thousands of failures.
- **A model repairs one cause at a time.** So a log that nobody can read does not stop the repair of others. All causes
  with the same fingerprint are one.
- **The model says what it expects of each sample before its program is run**, with values that it read in the log
  itself. A program that reads the wrong field would otherwise pass, and its mistake would become a test.
- **The samples become tests that every later parser must pass.** The model can neither see nor change the older ones, except
  for the first one that it failed.
- **A parser of AI waits for a person, unless somebody has set from which confidence on it does not.** The spec lets it go
  live without one. The owner decided otherwise, with the setting and the reviewer. People get an alert in both cases, the
  page says who wrote the version, and they can go back to the one before it.
- **The reviewer is another model than the author**, also if one model is registered under two names. If there is no other
  one, or it gives no usable answer, the parser waits for a person.
- **A parser is kept even if the reviewer still objects** after the last try, because it passed all checks and was paid
  for. The page shows the objections, and it never goes live by itself.
- **A waiting parser is of use only as long as the one that it was made from is live.** Accepting it repeats all checks,
  because logs and tests may have come since.
- **Alerts say nothing about the content of logs.** They leave the system, and an error can quote a log. The page shows it.
- **A source without a parser waits for a person.** There is nothing to repair, and nothing to compare a proposal with.
- **Starter parsers keep fields that they do not know** in `unmapped`. They refuse a body that has one
  bad line, because a record is parsed completely or not at all.
- **An old syslog line without a year gets it from the time of arrival**, so that a replay next year
  gives the same time.
- **What people set about the events of a source is part of a version of its parser**: the fields for groups and for the
  search, and the times that can be right. A changed setting gives a new version with the same program. If the parse worker
  read the settings itself, a raw file that is parsed twice could get its events from one try and its failures from
  another. And Storage ignores a second result of the same version, so a replay would have changed nothing.
- **A damaged setting does not stop parsing.** The last version goes on with the settings that it has, and the job that
  applies them says so in the log. Before, no log of the source was parsed until somebody repaired the setting.
- **A log whose time cannot be right fails**, like one that no parser can read, and takes the same way: a model looks for a
  mistake in the parser, and then a person decides. Stored as it is, it would be under a day where nobody looks for it.
- **A model may not answer with the time of arrival** for such a log. That would always pass the check, and hide the
  problem. Only a person can decide that, for the whole source. The time in the log stays in `metadata.original_time`.
- **The limits are 168 hours before the arrival and 10 minutes after it.** A laptop that was off for a week is still
  welcome, and clocks differ a little. The numbers are a first guess, and each source can have its own.

## A way in for old logs: proposed, not built

People agreed that old logs need a way of their own, so that the limits for live logs can stay narrow. This is how it could work:

- **A person starts an import**, for one source and one range of dates, and gets an endpoint and a token only for it. The token
  ends when they close the import.
- **It has its own queue and its own batcher**, so that a year of old logs never delays the live ones.
- **Each raw file of an import carries the range**, and the parse worker checks the times against it and not against the limits of the
  source. A replay then decides the same. A log outside of the range fails like any other with a time that cannot be right.
- **Its events are searchable at once, and rules look at them.** The signals say that they are old. They open no case and page
  nobody, except mandatory alerts.
- **Imported logs do not count** for silence, volume and machines that are never up to date.

Open: whether old signals should join the cases of today if they are about the same thing.

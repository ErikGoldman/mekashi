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
- **A parser of AI goes live without asking a person**, as the spec says. People get an alert, and the page says who
  wrote the version. They can go back to the one before it.
- **Alerts say nothing about the content of logs.** They leave the system, and an error can quote a log. The page shows it.
- **A source without a parser waits for a person.** There is nothing to repair, and nothing to compare a proposal with.
- **Starter parsers keep fields that they do not know** in `unmapped`. They refuse a body that has one
  bad line, because a record is parsed completely or not at all.
- **An old syslog line without a year gets it from the time of arrival**, so that a replay next year
  gives the same time.

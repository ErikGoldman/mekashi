# Handoff: Parsers

## What works

- The parse worker, on the portable interfaces. The proved program `core/parse_worker` runs it, and Rust
  carries out its calls in `parse_services.rs`.
- Starter parsers for CloudTrail, Google Workspace and syslog. They reproduce the golden events exactly.
- Tests inject errors before and after each read and write, and deliver messages twice. The output
  stays the same.
- Promotion, rollback and replay, on the local page too. The chaos test promotes, takes back and replays while every
  call is disturbed. In the end each record of a raw file is an event or a failure, and never both.
- Parser programs run in a process of their own, which can do nothing but compute. Tests try to fill the memory, to hang,
  to open files and to read the environment.
- Repair by AI. A model gets the parser, the error and up to two logs, and proposes a new program. If it
  passes the checks of every promotion, another model reviews it. The two go back and forth, and in the end the reviewer
  says how sure it is: low, medium or high. A setting says from which confidence on a parser goes live by itself. All others
  wait on the local page until a person accepts or rejects them. Once a parser is live, the logs are read again that no
  parser could read. The proved program
  `core/parser_repairer` runs it. No real model was tried, because that costs money.
- A person chooses the fields that signals are grouped by, for all sources or for one, on the local page.
- The index types, and the fields of each source that have such a value. A person picks a field by the values that recent
  events have in it. New events have the values in `indexed_values`, and older ones get them with a replay.
- The check of times. A log that is too old when it arrives, or from the future, waits like one that cannot be read.
- The record marker notes which records are finished, so the sweeper of Ingest can delete raw files. The chaos test
  deletes some while everything else goes on, and every log of theirs stays in the table.
- `local/` runs it as a real program and kills it again and again. Every accepted record still becomes
  events or a failure.
- On a developer machine, 16 MiB of syslog (180,000 lines) takes about 3 seconds.

## Known limits

- **If the machine kills a sandbox**, for example because it has no memory left, the record counts as one that the
  parser cannot read. A replay repairs that.
- **A log larger than 16 KB is never shown to a model.** If only such logs fail, a person has to change the parser.
- **A sender of nonsense can cause paid questions**: 4 to the author and 4 to the reviewer in 30
  minutes at most for each source, at $1 each at most.
- **Nobody knows yet how much the confidence of a reviewer is worth.** Only a paid evaluation with real models can say
  that, and none was run. Until then a person decides about every parser, unless somebody changes the setting.
- **If a person accepts a parser less than half an hour after AI wrote it**, the logs are read again when that half hour is
  over. The page can replay them at once.
- **After 5 causes that no model could repair, others are not noticed** until the parser changes.
- **A local parser is installed once.** Changing a starter file has no effect on existing local data.
- **The checks run in the process that promotes**, and take about as long as parsing 20 raw files twice.
- **The check for what AI leaves out has gaps.** It looks at words, not at their meaning. It does not notice a lost number
  below 24, which can be an hour, a value that the program contains, or two events that became one with all words in it. It looks at the 20
  newest raw files, and a log that comes later can still lose something.
- **A replay sends one message for each raw file at once.** A long one can make new logs wait.
- **A message about a deleted raw file becomes a dead letter** after 20 tries. That takes a repeated message or a
  replay that comes later than the time to live. No log is lost, but if the first try stopped before it counted the
  records, they are missing from the trends.
- **A record that no parser can read keeps its raw file until a person gives it up.** The local page offers that for one
  log at a time. It cannot be undone. The history of the settings says who did it.
- **A log that a sender repeats can wait for a person although its first copy is stored**, if the limit for late logs passed in between. It
  can cause a message about unlikely times. Giving it up loses nothing.
- **A test keeps its log as it is**, so a person must not paste secrets. A repair by AI
  keeps the logs that the model saw. Nothing can remove a test yet.

- **A changed setting makes a waiting proposal of AI outdated**, because the parser has a new version then. The model is asked
  again, and that costs money.
- **Old logs cannot come in yet without a change of the limit.** They need a way of their own. `DECISIONS.md` has a proposal.
- **Nobody checks that a group field exists.** A misspelled one finds nothing, and signals are not grouped by it.

## What does not exist yet

| Missing | Waits for |
| --- | --- |
| A program to deploy | The cloud adapters (B) |

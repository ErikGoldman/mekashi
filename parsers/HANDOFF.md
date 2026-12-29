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
- Repair by AI. A model gets the parser, the error and up to two logs, and proposes a new program. It goes live only if it
  passes the checks of every promotion, and then the logs are read again that no parser could read. The proved program
  `core/parser_repairer` runs it. No real model was tried, because that costs money.
- The record marker notes which records are finished, so the sweeper of Ingest can delete raw files. The chaos test
  deletes some while everything else goes on, and every log of theirs stays in the table.
- `local/` runs it as a real program and kills it again and again. Every accepted record still becomes
  events or a failure.
- On a developer machine, 16 MiB of syslog (180,000 lines) takes about 3 seconds.

## Known limits

- **If the machine kills a sandbox**, for example because it has no memory left, the record counts as one that the
  parser cannot read. A replay repairs that.
- **A log larger than 16 KB is never shown to a model.** If only such logs fail, a person has to change the parser.
- **A sender of nonsense can cause paid questions**: 3 in 30 minutes at most for each source, at $1 each at most.
- **After 5 causes that no model could repair, others are not noticed** until the parser changes.
- **A local parser is installed once.** Changing a starter file has no effect on existing local data.
- **The checks run in the process that promotes**, and take about as long as parsing 20 raw files twice.
- **A replay sends one message for each raw file at once.** A long one can make new logs wait.
- **A message about a deleted raw file becomes a dead letter** after 20 tries. That takes a repeated message or a
  replay that comes later than the time to live. No log is lost, but if the first try stopped before it counted the
  records, they are missing from the trends.
- **A record that no parser can read keeps its raw file until a person gives it up.** The local page offers that for one
  log at a time. It cannot be undone, and nothing notes who did it.
- **A test keeps its log as it is**, so a person must not paste secrets. A repair by AI
  keeps the logs that the model saw. Nothing can remove a test yet.

## What does not exist yet

| Missing | Waits for |
| --- | --- |
| A program to deploy | The cloud adapters (B) |

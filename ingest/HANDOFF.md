# Handoff: Ingest

## What works

- The endpoint, the batcher, the raw sweeper and the inbox sweeper, as a library that runs on the
  portable interfaces. The sweepers must run on a schedule, once a day.
- A preview counts what a new time to live would delete. The local page shows it and asks before it saves.
- Tests inject errors before and after each write, deliver messages twice and reorder them. Every
  acknowledged record is found in an announced raw object.
- `local/` runs it as a real program. A test there kills that program again and again while it
  receives logs, and nothing it accepted is lost.

## Known limits

- **A deletion that fails for 35 days in a row is not tried again**, because its status is gone then. The file stays. Each failed try is in the log.
- **The endpoint writes a note once a minute for each source**, that logs of it are on their way. It does so while it stores the log, and the sender
  gets the same answer if the note fails.
- **The preview counts files and requests, not bytes**, because a status does not hold the size. It reads the status of every raw
  file, and more files can be old enough by the time that a person agrees.

## What does not exist yet

| Missing | Waits for |
| --- | --- |
| A program to deploy, and tests on a real cloud, including a burst from idle | The cloud adapters (B) |
| Charts for users | Console (L). The local page shows them for developers |

# Handoff: Ingest

## What works

- The endpoint, the batcher, the raw sweeper and the inbox sweeper, as a library that runs on the
  portable interfaces. The sweepers must run on a schedule, once a day.
- Tests inject errors before and after each write, deliver messages twice and reorder them. Every
  acknowledged record is found in an announced raw object.
- `local/` runs it as a real program. A test there kills that program again and again while it
  receives logs, and nothing it accepted is lost.

## Known limits

- **A raw file can stay behind forever, in a very rare case.** If a batcher stops after it announced a file, and its
  message comes back only after the file passed its time to live and is being deleted, the batcher writes the file
  again. If the sweeper removes the status in that moment, no status is left that would lead to it. Nothing is lost,
  but the file is kept longer than it should be. A time to live is at least a day, and the message normally comes back
  after a minute.

## What does not exist yet

| Missing | Waits for |
| --- | --- |
| A program to deploy, and tests on a real cloud, including a burst from idle | The cloud adapters (B) |
| Charts for users | Console (L). The local page shows them for developers |

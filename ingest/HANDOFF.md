# Handoff: Ingest

## What works

- The endpoint, the batcher, the raw sweeper and the inbox sweeper, as a library that runs on the
  portable interfaces. The sweepers must run on a schedule, once a day.
- Tests inject errors before and after each write, deliver messages twice and reorder them. Every
  acknowledged record is found in an announced raw object.
- `local/` runs it as a real program. A test there kills that program again and again while it
  receives logs, and nothing it accepted is lost.

## What does not exist yet

| Missing | Waits for |
| --- | --- |
| A program to deploy, and tests on a real cloud, including a burst from idle | The cloud adapters (B) |
| The real V2, V3 and V7. Tests use the unverified stand-ins from `siem-contracts` | The core (D) |
| Raw data that is really deleted | Storage (H). A record counts as parsed only when its events are committed. Until then every raw object stays |
| Rows in `stage_stats`, and charts | Storage (H) must read the stats queue, and Console (L) draws them |

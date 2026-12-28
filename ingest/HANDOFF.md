# Handoff: Ingest

## What works

- The endpoint, the batcher, the raw sweeper and the inbox sweeper, as a library that runs on the
  portable interfaces. The sweepers must run on a schedule, once a day.
- Tests inject errors before and after each write, deliver messages twice and reorder them. Every
  acknowledged record is found in an announced raw object.

## What does not exist yet

| Missing | Waits for |
| --- | --- |
| A program to deploy, and tests on a real cloud, including a burst from idle and killed processes | The adapters (B) |
| The real V2, V3 and V7. Tests use the unverified stand-ins from `siem-contracts` | The core (D) |
| Raw data that is really deleted | Parsers (G). Until they mark records as parsed, every raw object stays |
| Rows in `stage_stats`, and charts | Storage (H) must read the stats queue, and Console (L) draws them |

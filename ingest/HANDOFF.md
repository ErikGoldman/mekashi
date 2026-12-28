# Handoff: Ingest

## What works

- The endpoint and the batcher, as a library that runs on the portable interfaces.
- Tests inject errors before and after each write, deliver messages twice and reorder them. Every
  acknowledged record is found in an announced raw object.

## What does not exist yet

| Missing | Waits for |
| --- | --- |
| A program to deploy, and tests on a real cloud, including a burst from idle and killed processes | The adapters (B) |
| The real V3 and V7. Tests use the unverified stand-ins from `siem-contracts` | The core (D) |
| The retention sweeper | A contract for the state of each record: pending, parsed or discarded. V2 needs it, and no stage is said to write it |
| Per-source stats | A contract for where a `StageStat` is sent |
| Removing bodies from `inbox/` | A rule for when that is safe. A message can be delivered again after its raw object exists |

Until the sweeper exists, nothing deletes raw objects or `inbox/` bodies.

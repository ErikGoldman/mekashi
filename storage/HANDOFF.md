# Handoff: Storage

## What works

- Committers for `events`, `parse_failures` and `stage_stats`, with a local Iceberg catalog.
- `events_current`, which hides copies of the same event, and DuckDB queries behind `QueryEngine`.
- The local page searches stored events and shows counts by hour, day and month.
- `make check` disturbs every call between processes at random, and kills the real programs.

## Known limits

- **The list of stored batches grows forever.** A committer reads the whole history when it starts and
  keeps it in memory. Before old snapshots are removed, the list must be saved somewhere else.
- **Many small files.** Every commit adds at least one, and nothing merges them yet.
- **A replay leaves the older parser's failures in `parse_failures`.** `StagedFile` does not say which
  version it belongs to.
- **Counts can be a little too high.** After a crash a log can be in two raw files, and each is counted.
  A replay counts its parse failures again. Events themselves are not doubled.
- **A query result has at most 10,000 rows.** A larger one is an error that asks for a `LIMIT`.
- **`Tables` in memory is a stand-in.** The chaos test uses it to be fast, and `killed_process.rs` uses the
  real one.

## What does not exist yet

| Missing | Waits for |
| --- | --- |
| Athena, BigQuery and their SQL translation | Test accounts (B) |
| Compaction and the removal of old snapshots | A place for the list of stored batches |
| The value index | V14 from the core (D) |
| The other tables | The stages that write them |
| Records marked as parsed | The gap about `BatchCommitted` in `contracts/HANDOFF.md` |

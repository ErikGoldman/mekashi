# Handoff: Storage

## What works

- Committers for `events`, `parse_failures`, `stage_stats`, `signals`, `signal_entities`, `group_reviews`,
  `case_history` and `cost_log`, with a local Iceberg catalog.
- `events_current`, which hides copies of the same event, and DuckDB queries behind `QueryEngine`.
- The value index, which lets a query about one address, host or user skip files. `make local` updates it every
  10 seconds.
- Small files of one day become one file, in every table. The local page shows how many files each table has.
- The local page searches stored events and shows counts by hour, day and month.
- `make check` disturbs every call between processes at random, and kills the real programs.

## Known limits

- **The list of stored batches grows forever.** A committer reads the whole history when it starts and
  keeps it in memory. Before old snapshots are removed, the list must be saved somewhere else.
- **Files that were merged stay on the disk**, because older snapshots name them. Removing old snapshots needs another
  place for the list of stored batches.
- **A merge gives way to every commit.** If commits come faster than a merge takes, the files of that table stay small.
  Each table needs one quiet moment of about a second.
- **PyIceberg has no public function that writes a data file**, so `merging.py` uses a private one. An update of the
  library can break it, and the tests would show that.
- **Counts can be a little too high.** After a crash a log can be in two raw files, and each is counted.
  A replay counts its parse failures again. Events themselves are not doubled.
- **The value index helps only a query that says what it is about** (`QueryRequest.about`). So far that is the search
  on the local page. Finding slow attacks, which looks for any entity, and the statements that a model writes read
  every file.
- **Each question to the index reads the whole index**, and it has one row per file. Fewer files would help.
- **A query result has at most 10,000 rows.** A larger one is an error that asks for a `LIMIT`.
- **`Tables` in memory is a stand-in.** The chaos test uses it to be fast, and `killed_process.rs` uses the
  real one.

## What does not exist yet

| Missing | Waits for |
| --- | --- |
| Athena, BigQuery and their SQL translation | Test accounts (B) |
| The removal of old snapshots | A place for the list of stored batches |
| The other tables | The stages that write them |

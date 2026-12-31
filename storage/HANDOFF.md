# Handoff: Storage

## What works

- Committers for `events`, `parse_failures`, `stage_stats`, `signals`, `signal_entities`, `group_reviews`,
  `case_history` and `cost_log`, in Iceberg tables.
- An Iceberg library of our own, `crates/iceberg`. `DECISIONS.md` says what it can do. PyIceberg is only in the tests.
- A query that names a range of time reads only the files of its days. Searches, rules and the investigator all do so.
- DuckDB queries behind `QueryEngine`. `events_current` hides copies of the same event, and `current_events(ids)` does it
  for a few events only.
- The value index, which lets a query about an email address, IP address, file hash or whatever people chose skip files.
  It is split by day too, so a question about one day reads only the index of that day. `make local` updates it every
  10 seconds.
- Small files of one day become one file, in every table. The local page shows how many files each table has.
- The tables can also be in S3, with Glue as the catalog. The same tests run in both places (the second time in `adapters/crates/aws-adapters/tests/tables.rs`), with `moto` as a stand-in
  for AWS. It has never run on AWS itself.
- The local page searches stored events and shows counts by hour, day and month.
- `make check` disturbs every call between processes at random, and kills the real programs.

## Known limits

- **The list of stored batches grows forever.** A committer reads the whole history when it starts and
  keeps it in memory. Before old snapshots are removed, the list must be saved somewhere else.
- **Each commit gets slower than the one before**, because Iceberg writes the whole list of snapshots again, about 0.6 KB for each.
  Without the time of the disk a commit took 1 ms in a new table, 8 ms after 1,000 commits and 20 ms after 5,000.
  On a disk it took 30 to 60 ms up to 5,000 commits, because every file is forced to the disk, and 44 to 138 ms after
  10,000, when the list had 6 MB. A busy disk made it up to 160 ms. `make load-test-tables` measures this.
- **A search for the files of a few days still reads the whole list of commits and of manifests**, but opens only the
  manifests of these days. For 2 of 1,095 days with 4 files each it read 2.6 MB in 24 ms, and for all days 22 MB in 0.9 s.
  A second search on the same snapshot took under 1 ms.
- **Files that were merged stay on the disk**, because older snapshots name them. Removing old snapshots needs another
  place for the list of stored batches.
- **A merge gives way to every commit.** If commits come faster than a merge takes, the files of that table stay small.
  Each table needs one quiet moment of about a second.
- **After a crash, files stay that no table names.** Nothing removes them yet.
- **Counts can be a little too high.** After a crash a log can be in two raw files, and each is counted.
  A replay counts its parse failures again. Events themselves are not doubled.
- **The value index helps only a query that says which values it wants** (`QueryRequest.having`). Finding slow attacks, which
  looks for any entity, reads every file of its time.
- **A question to the index without a range of time reads the whole index**, and it has one row per file.
- **A copy of an event can be seen once too often for up to an hour**, if two copies of it have different days. That needs a parser
  that finds another time in the same log, and a query about only one of the days. If the better copy goes away, the event can be missing as long. The job `list-outdated-copies` ends both.
- **Many events with copies need much memory.** `events_current` compares only events that are in two raw files, or twice in one.
  Normally there are few. After a crash or two of the batcher that is still so, but millions of them would not fit into 2 GB.
- **Tables from before the setting `write.parquet.row-group-limit` have large blocks**, and queries about them need more memory.
- **A query without a range of time reads the IDs of all events**, unless it uses `current_events(ids)`. With 30 million events
  that takes 1 to 2 seconds. No stage does so in normal work.
- **A query result has at most 10,000 rows.** A larger one is an error that asks for a `LIMIT`.
- **`Tables` in memory is a stand-in.** The chaos test uses it to be fast, and `killed_process.rs` uses the
  real one.

## What does not exist yet

| Missing | Waits for |
| --- | --- |
| Athena, BigQuery and their SQL translation | Test accounts (B) |
| The removal of old snapshots | A place for the list of stored batches |
| The other tables | The stages that write them |

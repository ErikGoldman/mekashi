# Handoff: Storage

## What works

- Committers for `events`, `parse_failures`, `stage_stats`, `signals`, `signal_entities`, `group_reviews`,
  `case_history` and `cost_log`, in Iceberg tables.
- An Iceberg library of our own, `crates/iceberg`. `DECISIONS.md` says what it can do. PyIceberg is only in the tests.
- A query that names a range of time reads only the files of its days. Searches, rules and the investigator all do so.
- DuckDB queries behind `QueryEngine`. `events_current` hides copies of the same event, and `current_events(ids)` does it
  for a few events only.
- The value index, which lets a query about an email address, IP address, file hash or whatever people chose skip files.
  It is split by day too, so a question about one day reads only the index of that day. The pipeline looks every
  10 seconds for what it lacks.
- Small files of one day become one file, in every table. Any number of workers can write these files and those of the index. The local page shows how many files each table has.
- The tables can also be in S3, with Glue as the catalog. The same tests run in both places (the second time in `adapters/crates/aws-adapters/tests/tables.rs`), with `moto` as a stand-in
  for AWS. It has never run on AWS itself.
- The local page searches stored events and shows counts by hour, day and month.
- `make check` disturbs every call between processes at random, and kills the real programs.

## Known limits

- **The notes about older commits never go away.** There is one for each raw file in each table, and one for each single row such
  as a signal. At 12 MB for a raw file, 1 PB a day makes about 80 million of each kind a day.
- **One copy of `store` publishes everything**, because a table takes one commit at a time. It adds up to 10,000 files at once. On this machine the
  computing for that takes 0.9 s, and for 1,000 files 0.07 s. On AWS the calls take longer, which nobody has measured. If a commit of 10,000 files
  takes 3 s there, which is a guess, 1 PB a day needs raw files of at least 4 MB.
- **The planner reads the list of all files every 10 seconds**, and remembers in memory what each file of the index is about. At 1 PB a day
  that grows by about 80,000 merged files a day, if the tables take 5 TB. After a year a smaller plan would be needed, such as one for each day.
- **A search for the files of a few days reads the whole list of manifests**, but opens only the
  manifests of these days. A small table has few manifests, and each can have all days. For 2 of 1,095 days with 4 files each it read 2.4 MB in
  12 ms, and for all days 2.7 MB in 70 ms.
  A second search on the same snapshot took under 1 ms.
- **Files that were merged or replaced stay on the disk.** Nothing deletes them yet, although the table does not list the old snapshots any more.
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
| The removal of files that no snapshot needs | A rule for how long a reader may still use one |
| The other tables | The stages that write them |

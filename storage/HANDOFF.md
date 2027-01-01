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
- The tables with very many rows (`events`, `parse_failures`, `value_index`) have up to 8 parts. Each is an Iceberg table of its own, such as
  `events_3`, so that somebody can commit to each at the same time. Only part 0 is used until there is so much work that more open. A query
  reads all of them and does not know that there are parts.
- Small files of one day become one file, in every table. Any number of workers can write these files and those of the index. The local page shows how many files each table has.
- The tables can also be in S3, with Glue as the catalog. The same tests run in both places (the second time in `adapters/crates/aws-adapters/tests/tables.rs`), with `moto` as a stand-in
  for AWS. It has never run on AWS itself.
- The local page searches stored events and shows counts by hour, day and month.
- `make check` disturbs every call between processes at random, and kills the real programs.

## Known limits

- **The notes about older commits never go away.** There is one for each raw file in each table, and one for each single row such
  as a signal. At 12 MB for a raw file, 1 PB a day makes about 80 million of each kind a day.
- **One program publishes each part of the tables**, because a table takes one commit at a time. It adds up to 10,000 files at once. On this machine the
  computing for that takes 0.9 s, and for 1,000 files 0.07 s. On AWS the calls take longer, which nobody has measured. If a commit of 10,000 files
  takes 3 s there, which is a guess, each part can take about 3,300 files a second. 1 PB a day is 2,900 files of 4 MB a second, so 8 parts leave
  room for a wrong guess. For a higher maximum, change `PartNumber` in
  `contracts/schemas/v1/tables.json` and run `make generate`. Everything else follows, also the services and queues on AWS.
- **The planner of each part looks every 10 seconds only at the days that changed.** After a start it has to see every manifest once, 100
  at a time. Today's files are all in memory: at 1 PB a day about 125,000 for each part, if the tables take 64 TB.
- **`parse_failures` has no days**, so each look at it and each merge there needs all of its manifests. That is no problem as long as
  failures are rare.
- **A new parser for a whole day of logs rewrites that day.** A commit opens only the days on which its raw files have rows, but there it reads
  the IDs in every file, and writes each file again that has one of them. For a busy day that are terabytes, in the one program that publishes.
- **A search for the files of a few days reads the whole list of manifests**, but opens only the
  manifests of these days. A small table has few manifests, and each can have all days. For 2 of 1,095 days with 4 files each it read 2.4 MB in
  12 ms, and for all days 2.7 MB in 70 ms.
  A second search on the same snapshot took under 1 ms.
- **Files that no table names stay for 35 to 70 days.** `sweep-tables` makes one round after the other, and each waits 35 days. That is only for
  what crashes leave behind, for the small tables and for the value index. Replaced files of events go after two to three days, once the
  detector is finished with them. A replaced file of the index cannot, because a repeated message could add it again. How large the index is
  compared with the events was not measured with real logs.
- **One process deletes the replaced files**, once a day. At 1 PB a day that are about 250 million files and as many notes in the database, which
  is an estimate. Whether one process can do that in a day is not measured.
- **One process looks for them**, with one request for each 1,000 files. At 1 PB a day that are about 1.5 million requests for each part (an
  estimate), so about two days. If the process ends before, the files that it did not reach wait for the next round.
- **Counts can be a little too high.** After a crash a log can be in two raw files, and each is counted.
  A replay counts its parse failures again. Events themselves are not doubled.
- **The value index helps only a query that says which values it wants** (`QueryRequest.having`). Finding slow attacks, which
  looks for any entity, reads every file of its time.
- **A question to the index without a range of time opens every file of the index**, although it reads only a few blocks of each.
- **One process answers each query, and only searches for a value get help.** What the index leaves, or the copies of the searchers, must fit into
  60 seconds of one machine. So at 1 PB a day these still fail: a value that is in very many events, such as one that is in 1% of a
  64-TB day, and a question without a value about a whole day. Athena could answer them, at about 5 dollars for each TB.
- **How fast a shared search is on AWS is not measured.** On this machine one searcher went through 205 MB of made-up events in 0.05 to 0.25 s. On AWS
  the first searchers need about a minute to start, and reading from S3 is slower.
- **On this machine nothing deletes `tmp/searches/`.** On AWS the bucket does so after a day. Few local searches are large enough to write there.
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
| Athena, BigQuery and their SQL translation | Test accounts (B), and a decision whether anybody needs them |
| The removal of files that no snapshot needs | A rule for how long a reader may still use one |
| The other tables | The stages that write them |

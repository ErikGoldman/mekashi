# Storage: decisions

- **The table itself says what it contains.** Each snapshot lists its batches, and a committer reads that
  list before it decides. There is no second record that a crash could leave behind.
- **A commit names the snapshot that it is based on.** If anything else was committed since, it fails and
  the messages are tried again. So two committers, or one that everybody thought was dead, cannot store a
  batch twice. V26 and V40 in `core/PROPERTIES.md` prove it.
- **The proved program `core/committer` decides what is committed, and Rust carries it out.** Rust answers its calls in
  `src/committer.rs`. `core/PROPERTIES.md` has what is proved.
- **After a commit the table is read again.** So the table itself says whether the commit happened, also after an
  error or a timeout.
- **Rows that nothing replaces have one version.** So one program serves all tables.
- **A batch that is stored already is announced again**, because the process that stored it may have
  stopped before it said so. Later stages must accept repeated announcements.
- **A message is finished only after its events are stored and announced.** `core/PROPERTIES.md` has the
  proof that this order loses nothing, and the chaos test checks that the committer keeps to it.
- **One bad file does not hold back the others.** If a commit can never work, each batch is tried alone.
- **`BatchCommitted` is sent only for `events`.** The other tables' messages do not name a raw object.
- **The failures of a raw file are committed after its events.** The committer of the events sends the `ParsedBatch` on to
  that of the failures. So both tables end with the result of the same parser, which is proved.
- **Parsers get their `ParsedBatch` back once its events are stored**, so that they can mark the records. A batch that
  a newer version replaced does not go back.
- **Every query has a process of its own.** It can be cancelled by ending the process, and queries do not
  wait for commits. The start costs about half a second.
- **A query can reach only the table files**, because an AI that read hostile logs may have written it.
- **DuckDB queries cost nothing extra**, so the engine records no cost.
- **`parse_failures` has no partition by day**, although the spec asks for one, because its rows have no
  time. That needs a new field in `ParseFailure`.
- **The value index has one row per file of events, with all its entities.** So a file is in it completely or not at all,
  and a file without any entity is known too.
- **It is split by day, like the events.** Somebody who is in the logs of every day is in every file, so only the days make a
  question about them cheap. With 10 million events in 30 days, the newest logs of such a person took 0.94 s without a range of
  time and 0.10 s for the last day.
- **The index is written after the events, by a process of its own.** No commit waits for it. A file that is not in it
  yet is read, which the proved program `core/query_route` decides.
- **A query about an entity sees only its events, whether files are skipped or not.** Otherwise the result would depend
  on how far the index is. There is one exception to know: if a record is in two raw files, and only the older parser
  found the entity, the older event is shown.
- **A query about some days does not look at the others for better copies of an event.** Such copies exist only if a parser found
  another time in the same log, and looking for them made every search read the IDs of all events. Instead a job looks at the whole
  table once an hour, and lists the few copies that are outdated because of a copy on another day. `core/search_by_day` proves
  that a query that leaves these out finds the same as one that reads everything, and that no list is needed if all copies are on
  the same day. Until the job has run, such a query can show an outdated copy.
- **A merge keeps every row, also hidden copies.** The spec says that it removes them, but `core/file_merging` shows
  that this can lose an event when a raw file is read again.
- **On AWS the proof of commits rests on one check of Glue**: `UpdateTable` refuses a `VersionId` that is not the current one.
  `moto` ignores it, so our stand-in adds the check as AWS documents it, and a test lets eight swaps meet after all of them have
  looked at the table. Whether AWS does what it documents must be tried in a test account.
- **DuckDB reads S3 itself**, and a query can still reach only the files of the tables, although the connection has credentials.
- **Outdated lists of snapshots are deleted, but no snapshot is.** Each commit writes the whole list into a new file, so 1,500 commits
  left 800 MB. The newest file has everything that the proofs of the committers rest on. Tables from before this setting keep them.

## Our own Iceberg library

`crates/iceberg` replaces PyIceberg. Its tables are ordinary Iceberg tables, version 2, in the same places and catalogs as before.

- **It does only what we use**: it creates a table, adds rows, replaces the rows with some values in one column, merges small
  files, and finds the files for a reader. It knows tables with one schema and at most a partition by day, and refuses all others
  as well as separate deletions, because it would read them wrongly.
- **Rattle decides, and Rust does what reaches outside.** Three proved programs decide: `table_change` whether a commit may
  happen, its number and time, and which manifests stay, go or are written again; `row_search` which files can have the
  replaced rows; `merge_choice` which files are merged. Rust reads and writes files and swaps the pointer in the catalog.
- **The encoding is in Rust, and tested, not proved.** Older manifests are compressed Avro files, so a proved encoder alone would not
  remove the Avro library, and Parquet needs one anyway. PyIceberg and the reader of DuckDB, which share no code, check the result.
- **A commit writes all of its files under new names, and then swaps one pointer.** A crash before the swap leaves files that
  nobody reads. They are not deleted, because after a lost answer nobody knows whether they are in use.
- **A commit is never repeated by the library.** So it no longer needs the setting `commit.retry.num-retries`. New tables still
  have it for other libraries.
- **A replacement is one snapshot.** PyIceberg made two, one that deletes and one that adds.
- **A commit writes only what the format demands**: its rows, the manifests that lose a file, the list of manifests and the metadata file.
  The metadata file must have every snapshot, and Iceberg has no other place for them. What was read before stays in memory,
  because no file but the pointer ever changes.
- **Every file is safe on the disk before the swap.** PyIceberg did not wait for the disk, so a power failure could leave a pointer
  to an empty file. The wait is most of the time of a save in a short table.
- **A reader can name the days it wants.** The list of manifests has the first and the last day of each, so whole manifests are
  left out without being opened, and then files. A file whose rows have no time is always read. This works for each table
  that is partitioned by day, whatever its other columns are.
- **PyIceberg is only in `python/iceberg-checker` now**, for tests: it reads what we write, and writes tables as Storage did before.
- **Python only runs DuckDB.** Rust tells it the files and the columns of each table.

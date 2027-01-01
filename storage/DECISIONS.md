# Storage: decisions

- **The table itself says what its newest commits brought.** Each snapshot lists its batches, and a committer reads that
  list before it decides. The table lists only 5 commits, because every commit writes the whole list again. What an older one
  brought is in notes in the key-value store, which are written before the commit leaves the list. V47 proves that a crash
  between the two does no harm. The notes have no end, so there is one for each raw file, about 200 bytes.
- **Whoever has the rows writes the files, and Storage only adds them.** Many parse workers can write at once, but a table takes one
  commit at a time. So the committer reads only the end of each file, which says how many rows it has and of which day.
  Adding 1,000 files takes about 0.1 s on this machine, however many the table has.
- **A finished file is checked before it comes into the table**: its folder, columns, day and number of rows. A wrong or missing one is refused,
  and the others go in.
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
- **One bad file does not hold back the others.** If a commit can never work, each half of its batches is tried alone, and so on.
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
- **The index is written after the events, by others.** No commit waits for it. A file that is not in it
  yet is read, which the proved program `core/query_route` decides.
- **Merges and the index are work for any number of workers.** A planner looks at the tables every 10 seconds and only says what
  is to be done: `merge_choice` chooses the merges, and files of events without an entry need one. The tidy workers read and write
  the files, which takes long and changes no table. The tidy committer puts up to 1,000 results into the tables at once, which is quick.
  Snowflake divides the merging of its small files in a similar way.
- **All of this work can be done twice, late or not at all.** A swap happens only if the table still has all old files and not
  yet the new ones, and a merge only if it has as many rows as its files. The planner remembers for an hour what it has given
  away. That only saves work, so it is in memory and two planners do no harm.
- **The index forgets slowly.** A file never changes, so what the index says about one stays true, also when the file is gone.
  The planner takes a file of the index out once more than half of its entries are about files that are gone. What it said about the others
  is missing until the next plan, and meanwhile queries read those.
- **Those who change a table in one process take turns.** Otherwise a slow commit would always lose to quick ones.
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
- **Outdated lists of snapshots are deleted, and the list itself stays short.** The value index and the list of outdated copies keep
  their newest 20 snapshots. The data files of a snapshot that is not listed any more stay for now.
- **A swap tries again if others change the table meanwhile**, as long as the table still has all files that were merged. A file never
  changes, so the merged one is still right. Before, a table that always changes would never have got larger files.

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
  The metadata file has every snapshot until a commit says that the oldest may go. What was read before stays in memory,
  because no file but the pointer ever changes.
- **Every file is safe on the disk before the swap.** PyIceberg did not wait for the disk, so a power failure could leave a pointer
  to an empty file. The wait is most of the time of a save in a short table.
- **A reader can name the days it wants.** The list of manifests has the first and the last day of each, so whole manifests are
  left out without being opened, and then files. A file whose rows have no time is always read. This works for each table
  that is partitioned by day, whatever its other columns are.
- **PyIceberg is only in `python/iceberg-checker` now**, for tests: it reads what we write, and writes tables as Storage did before.
- **Python only runs DuckDB.** Rust tells it the files and the columns of each table.

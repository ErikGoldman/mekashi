# Storage: decisions

- **The table itself says what it contains.** Each snapshot lists its batches, and a committer reads that
  list before it decides. There is no second record that a crash could leave behind.
- **A commit names the snapshot that it is based on.** If anything else was committed since, it fails and
  the messages are tried again. So two committers, or one that everybody thought was dead, cannot store a
  batch twice. PyIceberg's own retry is off, because it would add the rows on top, and
  the worker commits nothing to a table that lacks this setting. V26 in `core/PROPERTIES.md` proves the rest.
- **The proved program `core/committer` decides, and Rust and Python carry it out.** Rust answers its calls in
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
- **The index is written after the events, by a process of its own.** No commit waits for it. A file that is not in it
  yet is read, which the proved program `core/query_route` decides.
- **A query about an entity sees only its events, whether files are skipped or not.** Otherwise the result would depend
  on how far the index is. There is one exception to know: if a record is in two raw files, and only the older parser
  found the entity, the older event is shown.
- **A merge keeps every row, also hidden copies.** The spec says that it removes them, but `core/file_merging` shows
  that this can lose an event when a raw file is read again.

# Storage: decisions

- **The table itself says what it contains.** Each snapshot lists its batches, and a committer reads that
  list before it decides. There is no second record that a crash could leave behind.
- **A commit names the snapshot that it is based on.** If anything else was committed since, it fails and
  the messages are tried again. So two committers, or one that everybody thought was dead, cannot store a
  batch twice. PyIceberg's own retry is off, because it would add the rows on top.
- **The proved program `core/committer` decides, and Rust and Python carry it out.** Rust answers its calls in
  `src/committer.rs`. `core/PROPERTIES.md` has what is proved.
- **After a commit the table is read again.** So the table itself says whether the commit happened, also after an
  error or a timeout.
- **Rows that nothing replaces have one version.** So one program serves all three tables.
- **A batch that is stored already is announced again**, because the process that stored it may have
  stopped before it said so. Later stages must accept repeated announcements.
- **A message is finished only after its events are stored and announced.** `core/PROPERTIES.md` has the
  proof that this order loses nothing, and the chaos test checks that the committer keeps to it.
- **One bad file does not hold back the others.** If a commit can never work, each batch is tried alone.
- **`BatchCommitted` is sent only for `events`.** The other tables' messages do not name a raw object.
- **Every query has a process of its own.** It can be cancelled by ending the process, and queries do not
  wait for commits. The start costs about half a second.
- **A query can reach only the table files**, because an AI that read hostile logs may have written it.
- **DuckDB queries cost nothing extra**, so the engine records no cost.
- **`parse_failures` has no partition by day**, although the spec asks for one, because its rows have no
  time. That needs a new field in `ParseFailure`.

# Messages between Rust and the Python worker

`storage-worker --catalog FOLDER --blobs FOLDER` reads one JSON request per line on standard input, and
writes one JSON reply per line on standard output. It handles one request at a time. Everything else it
has to say goes to standard error. It ends when its input ends.

A reply is `{"answer": …}` or `{"error": {"kind": …, "message": …}}`. The kinds are those of `ErrorKind`.

| `operation` | Other fields | Answer |
| --- | --- | --- |
| `commits_after` | `table`, `snapshot_id` or null | `{"head", "commits": [{"snapshot_id", "items"}]}`, oldest first |
| `commit` | The fields of `Commit` in `tables.rs` | The new snapshot ID |
| `query` | `sql`, `max_rows`, `scope` | `{"columns", "rows"}` |
| `scanned_bytes` | `scope` | The size of all files that a query can read |
| `what_is_known` | `entity` | `[{"path", "facts"}]` for each file of events. The facts are those of `FileFacts` in Rust |
| `merge_small_files` | None | `{"merged"}`, the number of files that became fewer |
| `table_sizes` | None | `[{"table", "files", "bytes"}]` for each table with rows |
| `update_value_index` | None | `{"added", "removed"}`, both 0 if there is nothing to do |

- `commit` answers `conflict`, and changes nothing, if the table is not at `base` any more.
- `items` is what the caller wants to find again later. It is kept in the snapshot under `siem.items`.
- `scope` is `{"about", "skipped_files"}`: an entity or null, and files of events that have nothing about it. With an
  entity, `events_current` and `stored_events` have only its events.
- `update_value_index` adds at most 100 files, so it must be called again and again.
- `merge_small_files` merges at most 64 MB of one day in each table. It leaves a table alone if somebody else
  commits meanwhile.
- `query` accepts one `SELECT`. It can read `events_current`, `stored_events`, `parse_failures`,
  `stage_stats`, `signals`, `signal_entities`, `group_reviews`, `case_history` and `cost_log`, and no other file.

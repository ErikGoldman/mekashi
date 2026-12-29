# Messages between Rust and the Python worker

`storage-worker --catalog FOLDER --blobs FOLDER` reads one JSON request per line on standard input, and
writes one JSON reply per line on standard output. It handles one request at a time. Everything else it
has to say goes to standard error. It ends when its input ends.

A reply is `{"answer": …}` or `{"error": {"kind": …, "message": …}}`. The kinds are those of `ErrorKind`.

| `operation` | Other fields | Answer |
| --- | --- | --- |
| `commits_after` | `table`, `snapshot_id` or null | `{"head", "commits": [{"snapshot_id", "items"}]}`, oldest first |
| `commit` | The fields of `Commit` in `tables.rs` | The new snapshot ID |
| `query` | `sql`, `max_rows` | `{"columns", "rows"}` |
| `scanned_bytes` | None | The size of all tables |

- `commit` answers `conflict`, and changes nothing, if the table is not at `base` any more.
- `items` is what the caller wants to find again later. It is kept in the snapshot under `siem.items`.
- `query` accepts one `SELECT`. It can read `events_current`, `stored_events`, `parse_failures` and
  `stage_stats`, and no other file.

# Messages between Rust and the Python worker

The worker runs DuckDB. It knows nothing of Iceberg: each request says which files a table has.

`storage-worker local` or `storage-worker aws` reads one JSON request per line on standard input, and
writes one JSON reply per line on standard output. It handles one request at a time. Everything else it
has to say goes to standard error. It ends when its input ends.

A reply is `{"answer": …}` or `{"error": {"kind": …, "message": …}}`. The kinds are those of `ErrorKind`.

| `operation` | Other fields | Answer |
| --- | --- | --- |
| `query` | `sql`, `max_rows`, `wanted`, `tables` | `{"columns", "rows"}` |
| `outdated_copies` | `max_events`, `tables` | `[[event ID, its outdated copies]]` for events whose copies in the table `outdated_copies` must change |
| `look_up` | `values`, `index` | `[[file, whether it has an event with one of the values]]` for each file in the value index |

- `tables` is a list of `{"name", "columns": [[name, SQL type]], "files": [path]}`. A table without files is empty.
- `wanted` is `{"having", "window"}`. `having` is a list of `{"type", "value"}`. If it is not empty, `events_current` and
  `stored_events` have only events with one of these values. `window` is `{"start", "end"}` or null, and then they have only
  events from the start to before the end. The caller must send the files of all days that the window touches.
- With a window, a query needs the table `outdated_copies`, because the better copy of an event can be on another day, in a
  file that the caller did not send.
- `index` has the paths of the files of the value index.
- `query` accepts one `SELECT`. It can read `events_current`, `current_events(ids)`, `stored_events` and the other tables that
  the request names, and no other file.

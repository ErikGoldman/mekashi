# Parsers

A parser is a program in [VRL](https://vrl.dev) that turns one record into events. The `ActiveParser`
record of a source holds the program in use.

## Input and output

The program reads these fields:

| Field | Contents |
| --- | --- |
| `.body` | The body of the request, as the sender sent it |
| `.content_type` | What the sender said it is |
| `.received_at` | When it arrived, as text |

Its last expression is a list with at least one event:

| Field | Contents |
| --- | --- |
| `event_time` | A VRL timestamp. It is cut to milliseconds |
| `ocsf` | An object that matches `OcsfFields`. `type_uid` is `class_uid * 100 + activity_id` |
| `unmapped` | An object with everything that has no OCSF attribute |

The runtime adds the IDs, the parser version and the entities. A record is parsed completely or not
at all: one event with a mistake makes the whole record a `ParseFailure`.

A program has 10 seconds and can return 300,000 events. The same input must always give the same
events, so there is no clock and no random number. `runtime.rs` in `parsers/` lists the functions that
are left out.

## Entities

The `GroupFieldsSetting` of the source, or else the global one, names the fields. A path that starts
with `unmapped.` looks there, and any other path looks in `ocsf`. If there is a list on the way, all
its items count. Values are trimmed and lowercase. An `ip` gets its standard form, and is left out if
it is not an address.

## Staged files

Parsers write Parquet files with Zstandard compression to
`staged/<table>/<raw_object_id>/<SHA-256 of the file>.parquet`. No column has nulls. All columns are
text, except these:

| Column | Type |
| --- | --- |
| `schema_version`, `position`, `promotion_seq`, `record_index` | 64-bit integer |
| `event_time` | Timestamp in UTC with milliseconds |
| `entities` | List of `{type, value}`, both text |

`ocsf` and `unmapped` are JSON text, because their fields differ from event to event. `events` has the
fields of `Event`, and `parse_failures` those of `ParseFailure`.

`events` files are announced with a `ParsedBatch`, also when they have no rows. `parse_failures` files
are announced with a `StagedFile`, before the batch they belong to. The digest in the name is the
batch ID, so a message that arrives twice names the same file.

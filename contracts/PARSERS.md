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

A program runs in a process of its own, without environment, network or files. It has 10 seconds for a record, 5 minutes
for a raw file and 3 GiB of memory, and can return 300,000 events. If it takes more, only the records fail that it was
working on. The same input must always give the same
events, so there is no clock and no random number. `runtime.rs` in `parsers/` lists the functions that
are left out.

## Entities

The `GroupFieldsSetting` of the source, or else the global one, names the fields. A path that starts
with `unmapped.` looks there, and any other path looks in `ocsf`. If there is a list on the way, all
its items count. Values are trimmed and lowercase. An `ip` gets its standard form, and is left out if
it is not an address.

## Index types

People search for values such as an address or a hash. `IndexTypesSetting` has the list of kinds, and says for each when two
values are the same. `IndexFieldsSetting` says where they are: a source has the places of the global list and those of its
own, and a kind can have several places. The paths are like those of the group fields. The two are separate, so that a
value that people can search for never changes which signals belong together.

## Times

`event_time` may be at most 168 hours before `received_at` and 10 minutes after it. `EventTimesSetting` can change that for a
source. Otherwise the record fails like one that the program cannot read, so the repair looks at it, and then a person. A
person can also decide that such events get the time of arrival. `ocsf.metadata.original_time` has the other one then.
`machine` in `parse_failures` says who sent a log with such a time.

## Finished files

Parsers write their rows straight into files of the tables, with `RowWriter` of Storage. There is one file for each day, in
the folder of its table, and its name has the ID of the raw file and the digest of the content. Nobody can see its rows before
Storage adds it to the table. No column has nulls. All columns are text, except these:

| Column | Type |
| --- | --- |
| `schema_version`, `position`, `promotion_seq`, `record_index` | 64-bit integer |
| `event_time`, `received_at` | Timestamp in UTC. Storage keeps microseconds, and parsers give milliseconds |
| `entities`, `indexed_values` | List of `{type, value}`, both text |

`ocsf` and `unmapped` are JSON text, because their fields differ from event to event. `events` has the
fields of `Event`, and `parse_failures` those of `ParseFailure`.

One `ParsedBatch` names all files of a raw file, with their sizes. The lists are empty if there are no rows, and Storage hears
of it anyway. It names the version of the parser.
Storage commits the events first, and then sends the same message on for the failures. The rows of a newer version take the place of the older ones. The digest in the name
makes sure that a message that arrives twice names the same file.

## Going live

`ActiveParser` has the parser in use, and in `settings` what people set about its events. Nobody may parse with other
settings. If they change, there is a new version with the same program, and `only_settings_changed` says so.
`older_parser/<source>` in the KV store has every version before the active one.
`parser_test/<source>` has the `ParserTest` records. A test is never changed or removed. The parser may return more
fields than a test expects. `RawObjectRef.is_replay` asks to parse a raw file again.

`unread_logs` in the KV store has a note for each source with logs that a parser could not read. The parse worker writes
it before it hands on the raw file. It names up to 5 causes, with up to 2 logs of at most 16 KB for each. The repairer
removes it once a newer parser gets these raw files. `written_by_ai` in `ActiveParser` says that a model wrote the program.

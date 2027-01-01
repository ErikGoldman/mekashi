# Ingest: decisions

- **A sender posts to `/v1/logs/{source_id}`** with `Authorization: Bearer <credential>`. A `202`
  means the body is in the queue or in blob storage. After any other answer, or none, the sender
  keeps the data and tries again.
- **One request is one record.** Ingest does not look inside a body. Splitting it into events is the
  parser's work.
- **An unknown source and a wrong credential get the same answer**, so a stranger cannot find out
  which sources exist. The credential is checked before the body is read.
- **A body is at most 16 MiB**, counted after decompression, because a small body can expand to
  gigabytes. Only gzip is supported. Ingest undoes
  it and compresses again with Zstandard, so every stored body has one format.
- **`Idempotency-Key` is optional.** The same key with the same body gives the same record ID, so a
  repeated request does not become a second event. The ID also covers the body: a key reused for
  other data must not hide that data as a duplicate.
- **The ID of a raw object is the SHA-256 of its framed bytes**, and its date is that of its newest
  record. A batch that is delivered again finds its own object and does not write a second one.
- **A record can be in two raw objects** when a retry groups the messages differently. It keeps its
  record ID, so Storage can hide the copy.
- **An acknowledged record gets 20 tries** before it becomes a dead letter. Only a message that is no
  envelope becomes one at once.
- **A sent record is counted once per raw object.** If a retry puts it in two, it is counted twice, so
  a trend can be slightly high after an outage. Refused requests are not counted.
- **There is no ingest cap and no `429`**, because budgets only alert.
- **A `503` with `Retry-After` means that this endpoint has no memory left** for another body. It counts the bytes that it holds, and reads and
  decompresses a body in small steps, so that many large bodies at once cannot end the process. The sender tries again, and
  AWS starts more endpoints when they are busy.
- **The batcher sorts the messages of a batch by source, and takes at most 64 MB of bodies at once.** So few sources share a raw file, the raw
  files are large, and its memory has a limit. An envelope says how large a stored body is.

- **The order of the steps is proved to lose nothing.** `core/PROPERTIES.md` says which step needs which, and
  the chaos test checks that Ingest keeps to it.
- **The proved program `core/batcher` runs the batcher.** Rust only carries out its calls, in
  `batch_services.rs`. The program takes one batch at a time, so a second batch in the same process waits.
  There is no second version in Rust, because two could differ.

## Deleting raw objects

- **Ingest creates the status of a raw object before it announces the object**, with every record
  waiting. Without a status nothing is deleted.
- **Anything unknown keeps the data**: no time to live, a damaged setting or status, or a program that
  fails. A damaged setting of one source never falls back to the global one.
- **The sweeper writes `deletion_started` before it deletes.** The write fails if a parser changed the
  status in the meantime, and it tells parsers to leave the object alone. The status goes last, so an
  interrupted deletion is finished by the next run.
- **A deletion that has started is finished**, even if someone makes the time to live longer.

## Deleting bodies from `inbox/`

- **Bodies are compressed with Zstandard**, because they stay for weeks.
- **A body is deleted 35 days after it arrived, and only if it is in a raw object.** No queue keeps a
  message that long, so nothing can ask for the body again.
- **A body that is in no raw object stays forever.** Its message failed, and a person must look at it.

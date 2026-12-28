# Ingest: decisions

- **A sender posts to `/v1/logs/{source_id}`** with `Authorization: Bearer <credential>`. A `202`
  means the body is in the queue or in blob storage. After any other answer, or none, the sender
  keeps the data and tries again.
- **One request is one record.** Ingest does not look inside a body. Splitting it into events is the
  parser's work.
- **An unknown source and a wrong credential get the same answer**, so a stranger cannot find out
  which sources exist. The credential is checked before the body is read.
- **A body is at most 16 MiB** and must not be compressed. A compressed body gets `415`, because
  storing it as it is would hide its text from parsers.
- **`Idempotency-Key` is optional.** The same key with the same body gives the same record ID, so a
  repeated request does not become a second event. The ID also covers the body: a key reused for
  other data must not hide that data as a duplicate.
- **The ID of a raw object is the SHA-256 of its framed bytes**, and its date is that of its newest
  record. A batch that is delivered again finds its own object and does not write a second one.
- **A record can be in two raw objects** when a retry groups the messages differently. It keeps its
  record ID, so Storage can hide the copy.
- **An acknowledged record gets 20 tries** before it becomes a dead letter. Only a message that is no
  envelope becomes one at once.
- **There is no ingest cap and no `429`.** The spec's text for F still has them, but budgets now only
  alert.

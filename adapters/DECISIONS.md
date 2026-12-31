# Adapters: decisions

## Local

- **Blobs are plain files, not SeaweedFS as the spec says.** SeaweedFS would be one more program to
  install and run. Its use is to test the S3 code without AWS, so it belongs with the AWS adapter.
- **Queues, the KV store and secrets are in one SQLite file.** It syncs to disk on every commit, so a
  message is safe once `send` returns.
- **A delivered message has a lease of one minute.** If its handler dies, the message comes back.
- **A retry waits**, first one second and then twice as long each time, up to five minutes. Without
  that, 20 tries would be over in moments, and a short outage would make dead letters.
- **The last 500 succeeded messages of each queue are kept**, so that a person can look at them.
- **Test faults are not in the adapters.** `siem_contracts::testing::Faulty` wraps any adapter, so the
  cloud adapters can use it too.

## AWS

- **No adapter repeats a write by itself.** The SDK would. If the first try had arrived, the second would return `conflict`
  or send a message twice.
- **A missing table or bucket is a `permanent` error and never `not_found`.** Otherwise a wrong name would look like an empty
  store.
- **All reads of the table are consistent reads.** They cost twice as much, but a stale answer would break the proofs.
- **A lease of one minute is extended while the handler works**, so a dead program delays its messages by a minute at most.
- **A body with characters that SQS refuses travels as base64.** Someone who writes a log can put such characters into a name.
- **A dead letter is stored before the message is deleted.** A crash between the two gives two dead letters.
- **The stand-in is `moto`**, because it needs no Docker and covers all four services. `python/stand-in-for-aws` adds what it lacks: Glue's check of versions, and
  which queue, table or secret a call is about. SeaweedFS covers only S3.

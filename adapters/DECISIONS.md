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

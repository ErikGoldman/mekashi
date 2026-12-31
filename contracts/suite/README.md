# Shared behavior suite

What every implementation of the portable interfaces must do. The fakes pass these scenarios, and
Workstream B runs `adapters.json` against the real adapters. The runner is
`siem_contracts::testing::suite`.

| File | Covers | Run against |
| --- | --- | --- |
| `adapters.json` | BlobStore, Queue, Handler, KV, RunningCounts, Secrets, Clock | Fakes, and every cloud adapter |
| `gateways.json` | Budget, QueryEngine, ModelGateway | Fakes |
| `identity.json` | Known answers for `event_id` and `signal_id` | The ID functions |

## Scenario format

A scenario starts with empty stores and a clock at 2026-01-01T00:00:00.000Z. Each step has:

- `op` and `args`: the operation, such as `kv.get`.
- `returns`: the exact expected result. If it is absent, the step only has to succeed.
- `fails`: the expected error kind, in place of `returns`.
- `save_as`: keeps the result. Later steps use it as `"$name"`, in `args` or in `returns`.

Conventions:

- Blob data is text in which each character is one byte (Latin-1), so any byte can be written.
- `blob.list`, `kv.query` and `query.results` follow every page and return all items. `limit` sets
  the page size, so a small limit tests paging.
- `kv.get` returns `[value, version]`, `kv.query` returns `[sort, value]` pairs, and `kv.batch_get`
  returns values or null.
- `queue.deliver` delivers one batch to a handler and returns `[body, attempt]` pairs. `outcomes`
  maps a body to `retry`, `dead_letter` or `unlisted`. Any other body succeeds.
- `repeat` in `queue.send` and `kv.put_if_absent` repeats the text, to reach the size limits.

Operations that are not part of an interface set up the target: `clock.advance`,
`secrets.given`, `queue.duplicate_next`, `queue.reverse_next`, `queue.dead_letters`,
`faults.fail_next`, and in `gateways.json` the `given` operations. A runner for a real adapter
implements them with its own means, such as a proxy that drops a response.

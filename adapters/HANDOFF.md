# Handoff: Adapters

| Target | State |
| --- | --- |
| Local | Passes every scenario in `contracts/suite/adapters.json` |
| AWS | Not started. Needs a test account and a spending limit |
| Google Cloud | Not started. Needs the same, and first the batching spike from the spec |

Local adapters are for development. Secrets are plain text, and only one process should deliver from
a queue, because `release_leases` assumes that.

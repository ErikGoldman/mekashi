# Handoff: Adapters

| Target | State |
| --- | --- |
| Local | Passes every scenario in `contracts/suite/adapters.json` |
| AWS | S3, SQS, DynamoDB and Secrets Manager pass every scenario against `moto`, a stand-in for AWS on this machine. Never run on AWS itself, which needs a test account and a spending limit |
| Google Cloud | Not started. Needs the same, and first the batching spike from the spec |

Local adapters are for development. Secrets are plain text, and only one process should deliver from
a queue, because `release_leases` assumes that.

## AWS: what the deployment must set

- **The table** has the text keys `partition` and `sort`. Its time-to-live setting names `remove_at`.
- **Each queue is a standard queue with a second one for dead letters**, which has `_dead` at the end of its name. A message whose handler dies each time comes back
  forever, so a redrive policy with a high count, such as 100, should move it too.
- **The program that starts the adapters builds the clients**, and its role needs only what they call. `make check-deployment` tests the roles.

## AWS: what the stand-in cannot show

- Whether S3, SQS and DynamoDB accept every request, and how fast they are.
- Whether SQS returns a whole batch at once. It can return fewer messages than it has, so the scenario "one batch can end three
  ways" may need several tries there.
- Real throttling. The tests make it up from the codes in the documentation.

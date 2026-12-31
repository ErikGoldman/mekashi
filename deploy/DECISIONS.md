# Deployment: decisions

- **DuckDB answers the queries on AWS too**, as the spec wants it by default. Athena can come later, for tables that are too
  large for one worker.
- **One program has all stages**, and an argument chooses which of them run. So there is one container to build, and each
  stage can still have an identity of its own.
- **A stage that panics ends the process**, so that the platform starts a new one. Otherwise its queue would fill and the
  process would look healthy.
- **`deploy/crates/aws-pipeline` may use Amazon's libraries**, because something must give the adapters to the stages. No stage
  can: `check-cloud-imports` refuses it.
- **The pause button of the local page pauses every job**, also the two that delete old files. Before, those went on.
- **Eight services instead of one for each stage and job.** Stages with nearly the same rights share a role, because 27 services
  would cost three times as much when idle. Separate are those that meet strangers: the endpoint, the parsers that an AI wrote,
  the AI models, and the alerts that go to addresses people chose. Only `store` can change the tables.
- **Programs have public addresses and no way in.** A NAT gateway would hide the addresses, and costs extra for every gigabyte.
- **A new version stops the old one first**, except for the endpoint. A job must not run twice at once, because it could pay
  twice for a model. Work waits in the queues for a minute.
- **The health check asks nothing of AWS.** During an outage there, the load balancer would otherwise replace every process.
- **The container is only filled, not built, from the repository**, because the proofs take hours.
- **OpenTofu gets the names of the queues, stages and jobs a second time.** `make check-deployment` fails if they differ from Rust.
- **The host check runs at every start, not once per deployment**, because AWS can start a container on other hardware later. It
  takes less than a second. Programs that run a whole stage have no known answers, so they only get an empty batch.

# Handoff: Deployment

It has never run on AWS itself, and nobody has built the container yet, because this machine has no Docker.

## What works, on this machine

- `crates/pipeline` connects the stages. The local program and the one for AWS use the same code.
- `crates/aws-pipeline` is one program with six parts. `run` runs stages and jobs, `do` does jobs once, `receive` takes
  logs over HTTP, `scale` starts and stops copies of the others, `watch` sends test logs, and `add-source` lets a sender in and prints its credential once.
- `aws/` has the OpenTofu files: a bucket, a table, queues, a network, a load balancer and a service for each group of stages, each with its own role.
- **The number of copies follows the work.** Without work only the endpoint, `scale` and `watch` run.
- **What the copies cost counts for the budgets and the spending limit.** At the limit `scale` stops everything but `collect` and `alert`.
- `make check-deployment` deploys all of it to a stand-in for AWS. A second run must change nothing. Then it starts the endpoint,
  `scale` and `watch`, each with the command, the settings and the rights that it would have on AWS, and sends CloudTrail logs. Every other service starts
  only when `scale` wants a copy, and both signals and a test log must arrive. No service may log a warning, except that there is no alert
  channel and no model. Then it stops all services as AWS would, and runs each schedule once. In the end it destroys
  everything and looks for leftovers.
- `make image` collects the content of the container and builds it. The content was tried once by hand, with the files of the
  base image, without rights to write and without privileges. The same test passed.

- Each start of `run` first asks the proved programs all known answers, and logs the kernel and the level of the processor. The
  proofs assume Linux 6.18 and level 3, and Fargate may have neither. One wrong answer ends the process, and AWS goes back to the
  version before.
- CloudWatch has a dashboard with the queues and the services. An e-mail goes to the operators if a dead letter waits, or if work
  waits for more than an hour, if detection is 10 minutes behind, or if a program writes an alarm.
- `watch` tests the whole way of a log once a minute. An e-mail goes to the operators if a test log takes more than 10 minutes, or if the endpoint
  could not be reached for 5 minutes. The dashboard shows how long test logs take.

## How to deploy

1. `make image CONTAINERS=docker IMAGE=<registry of the account>/siem`, and push it.
2. In `aws/`: `tofu init`, then `tofu apply` with a region, the digest of the image, a certificate, the name in it, the allowed senders and the addresses of the
   operators.
   Keep the state somewhere safe, such as a bucket with a lock. It is a local file if nobody configures that.
3. Point the name in the certificate to the output `address` with a CNAME record. An A record alone is not enough for `watch`. Until then, operators get
   the alarm that nobody can reach the endpoint.
4. `aws-pipeline add-source cloudtrail "CloudTrail"` with the output `settings` as environment variables.

## What is missing

| Missing | Why it matters |
| --- | --- |
| The console with a sign-in | Nobody can add an alert channel or a model on AWS, or look at a case. Alerts become dead letters after 20 tries. A person must decide how people sign in |
| A first run in a test account | See below |
| A measurement of `store` | A table takes one commit at a time, so there are up to 8 parts, each with a service of its own. How much one can add on AWS is not measured |
| Google Cloud | Nothing exists |

## What the stand-in cannot show

- Whether AWS accepts all of it. It checks which queue, table, file and secret a role may use, but no conditions. So nothing tests
  that `receive` can only look up sources, or that nobody can replace a file.
- The rights that only an alert channel or a model needs: the secrets, and most of what `think` does.
- Whether a container starts, passes its health check, and reaches the registry.
- Whether the alarms fire. The stand-in neither counts the lines with `alarm: ` nor runs the query of the dashboard nor sends an e-mail.
- Whether `watch` reaches the load balancer by IPv6. The test gives it the local address of the endpoint instead. In an account that turned off
  `dualStackIPv6` for ECS, or has no such setting, its container gets no address of that kind.
- Whether the lines of `watch` become metrics. So the two alarms and the chart about test logs were never seen at work.
- What it costs. By the prices that I remember, it takes roughly 95 dollars a month when idle: the load balancer, the addresses, two endpoints,
  `scale`, `watch`, and the short runs of the jobs. Check that first.
- How fast many copies are, and how long Fargate takes to start them.

## Limits

- **AWS allows a new account only few processors at once.** Somebody must ask for more before a large customer comes.
- One installation per account and region, because the Glue database is always called `siem`.
- `destroy` stops as long as there are logs, unless `delete_data_on_destroy` is set. Secrets that people created stay.

# Handoff: Deployment

It has never run on AWS itself, and nobody has built the container yet, because this machine has no Docker.

## What works, on this machine

- `crates/pipeline` connects the stages. The local program and the one for AWS use the same code.
- `crates/aws-pipeline` is one program with three parts. `run` runs stages and jobs, `receive` takes logs over HTTP, and
  `add-source` lets a sender in and prints its credential once.
- `aws/` has the OpenTofu files: a bucket, a table, queues, a network, a load balancer and eight services, each with its own role.
- `make check-deployment` deploys all of it to a stand-in for AWS. A second run must change nothing. Then it runs each service
  with the command, the settings and the rights that it would have on AWS, sends CloudTrail logs to the endpoint, and waits for
  both signals. No service may log a warning, except that there is no alert channel and no model. In the end it destroys
  everything and looks for leftovers.
- `make image` collects the content of the container and builds it. The content was tried once by hand, with the files of the
  base image, without rights to write and without privileges. The same test passed.

- Each start of `run` first asks the proved programs all known answers, and logs the kernel and the level of the processor. The
  proofs assume Linux 6.18 and level 3, and Fargate may have neither. One wrong answer ends the process, and AWS goes back to the
  version before.
- CloudWatch has a dashboard with the queues and the services. An e-mail goes to the operators if a dead letter waits, or if work
  waits for more than an hour.

## How to deploy

1. `make image CONTAINERS=docker IMAGE=<registry of the account>/siem`, and push it.
2. In `aws/`: `tofu init`, then `tofu apply` with a region, the digest of the image, a certificate, the allowed senders and the addresses of the
   operators.
   Keep the state somewhere safe, such as a bucket with a lock. It is a local file if nobody configures that.
3. Point the name in the certificate to the output `address`.
4. `aws-pipeline add-source cloudtrail "CloudTrail"` with the output `settings` as environment variables.

## What is missing

| Missing | Why it matters |
| --- | --- |
| The console with a sign-in | Nobody can add an alert channel or a model on AWS, or look at a case. Alerts become dead letters after 20 tries. A person must decide how people sign in |
| A first run in a test account | See below |
| More processes under load | The number of processes is fixed |
| Google Cloud | Nothing exists |

## What the stand-in cannot show

- Whether AWS accepts all of it. It checks which queue, table, file and secret a role may use, but no conditions. So nothing tests
  that `receive` can only look up sources.
- The rights that only an alert channel or a model needs: the secrets, and most of what `think` does.
- Whether a container starts, passes its health check, and reaches the registry.
- Whether the alarms fire.
- What it costs. By the prices that I remember, everything together takes roughly 300 dollars a month when idle. Check that first.

## Limits

- One installation per account and region, because the Glue database is always called `siem`.
- `destroy` stops as long as there are logs, unless `delete_data_on_destroy` is set. Secrets that people created stay.

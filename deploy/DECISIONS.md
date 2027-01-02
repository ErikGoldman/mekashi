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
- **Nine services instead of one for each stage and job.** Stages with nearly the same rights share a role, because 27 services
  would cost three times as much when idle. Separate are those that meet strangers: the endpoint, the parsers that an AI wrote,
  the AI models, and the alerts that go to addresses people chose. Only `store` and its siblings `store-1` and so on can change
  the tables.
- **Programs have public addresses and no way in.** A NAT gateway would hide the addresses, and costs extra for every gigabyte.
- **Jobs that run by the clock are not part of a service.** The scheduler of AWS starts each in a short run of its own, with the
  rights of the service that it belongs to. Otherwise no service could ever stop. A run that fails tries again up to five times.
  Jobs that follow the work of a service, such as the look for small files to merge, stay in it.
- **The silence check runs every 10 minutes on AWS**, and every 30 seconds locally. Each run costs at least a minute of computing.
- **Whoever is asked to stop finishes the batch that it has**, and takes no other. AWS waits two minutes and then ends it. The messages
  of an unfinished batch come back a minute later, so nothing is lost.
- **The number of copies follows the work, and nobody sets a target.** The small service `scale` looks at the queues every 15 seconds,
  and the proved program V44 decides. The scaling of AWS itself wants a target for each queue, takes minutes to notice the first
  message after a break, and cannot see what waits in the database for a model.
- **`scale` has few rights**: it counts messages, reads three waiting lists, the limit and what was spent, says what the copies cost, and changes
  their number. If it stops, everything stays
  as it is until AWS has started it again.
- **The running counts and the notes of the detector have a DynamoDB table of their own**, without a backup. Made-up names can fill it, and only the
  detector may write there. AWS deletes old ones for nothing.
- **Each change of a count and each note is a cost**, at the price in `dollars_per_million_database_changes`. They are recorded ten cents at a time.
  When a program stops, up to ten cents are forgotten. What the rest of the database costs is not counted yet.
- **`parse` may write new files into the folders of two tables**, but not see or change the tables. It runs parsers that an AI wrote,
  so S3 has to refuse every write to a name that exists. No program ever replaces a file, so that holds for all of them.
- **`tidy` writes merged files and the index, with as many copies as there is work.** It may write new data files for every table, and can change none.
- **`search` does parts of large searches**, with as many copies as there is work, and none otherwise. It may read all tables, and write only into
  `tmp/searches/`, where the bucket deletes everything after a day. At the spending limit it stops, and then a large search fails.
- **`store` has one copy at most**, because a table takes one commit at a time. So everything that takes long is done by others, and it takes
  large batches. The services `store-1` and so on do the same for the later parts of the largest tables. They have no copies
  until `scale` opens their parts.
- **`scale` opens twice as many parts when more than 30,000 raw objects wait for each open one**, and waits five minutes before it opens more.
  After an hour with little to do it closes half of them. At the spending limit nothing changes, because then nobody commits.
  The numbers are guesses. Too many parts cost little, because their services stop when nothing waits.
- **Each part adds three queues**, and `scale` asks each queue every 15 seconds. By the prices that I remember, all of them cost about a dollar or two a month.
- **`scale` may write one record of the database**, the one that says which parts are open.
  `think` has one, because no limit of cost was tried with more.
- **The number of endpoints follows their processor**, because they have no queue. AWS does that itself.
- **What waits for its next try counts as work**, because SQS does not tell the two apart. So many failing messages can hide that there
  are too few copies, and a program stays as long as something fails.
- **Changed settings of events count after up to 10 minutes on AWS**, and after 5 seconds locally. They need no other program.
- **The endpoint and the load balancer are always there**, although the spec wants no computing cost without data. A sender cannot
  wait until a program has started. The owner of the project agreed.
- **A new version stops the old one first**, except for the endpoint. A job must not run twice at once, because it could pay
  twice for a model. Work waits in the queues for a minute.
- **The health check asks nothing of AWS.** During an outage there, the load balancer would otherwise replace every process.
- **The container is only filled, not built, from the repository**, because the proofs take hours.
- **OpenTofu gets the names of the queues, stages and jobs a second time.** `make check-deployment` fails if they differ from Rust.
- **The host check runs at every start, not once per deployment**, because AWS can start a container on other hardware later. It
  takes less than a second. Programs that run a whole stage have no known answers, so they only get an empty batch.
- **Operators hear after 10 minutes that detection is behind**, and after an hour for every other queue. That goes to `operator_emails` and to the
  dashboard in CloudWatch, and not to the sources or pages of the customer, who cannot repair it. It also fires if the spending limit
  holds detection back. Files of events wait for the detector as long as that takes, at most about 35 to 70 days.
- **A message with `alarm: ` is only for operators.** It never becomes a log, a signal or a case, because a customer can only act on what is about
  their own sources, rules and budgets. The owner of the project decided that.
- **On AWS, the output of each program is the place for alarms.** CloudWatch counts these messages in it, tells `operator_emails` within about
  5 minutes, and shows the texts on the dashboard. This needs no database, so it also works while that is out, and it includes the endpoint
  and the program that scales. The output is kept for 365 days. No program has the right to read it.
- **Each program has an alarm of its own in CloudWatch**, because one that already rings does not ring again when a second program fails.
- **Locally, `/operator` shows the alarms** to admins. They are in memory, so they are gone after a restart. There is no role for operators,
  because whoever runs the system on one machine is its admin too.
- **An alarm has only IDs, names, counts and kinds of errors.** An error about unreadable JSON would quote the JSON, and with it a customer's log. Other messages
  in the output of a program are not checked for that yet.
- **The audit log arrives within about 10 minutes on AWS**, because a check sends it. A job would need a program that always
  runs. Locally it takes 5 seconds.

## Test logs

- **The system sends a log to itself once a minute**, through the public address and with a credential, like any sender. Operators see how long it takes to the
  detector. The queues cannot show that: a queue that is empty also looks fine if nothing reaches it.
- **Only while others send logs too.** A log a minute would keep `collect`, `parse`, `store` and `detect` awake for ever, which costs roughly 200 to 250 dollars a
  month by the prices that I remember. While nobody sends, the test only asks the endpoint whether it is there, and wakes nobody.
- **After a failure only a real log opens the entrance again**, even if nobody else sends. That an endpoint answers does not show that it
  can store a log.
- **One failed try means nothing.** Silences wait, and operators hear of it, only after 5 minutes without a try that worked.
- **`watch` is a service of its own that is always there.** It costs about 13 dollars a month. In `scale` it would cost nothing, but then the
  one that starts all others would have a credential and talk to the internet, and nobody would notice if both stop.
- **`watch` comes in by IPv6.** The load balancer only lets in the senders that somebody allowed, and a program on Fargate has another IPv4 address at
  each start. A NAT gateway with a fixed one would cost about 36 dollars a month more. IPv6 is free, and the load balancer allows exactly the network of
  this installation. The logs use the public name, the certificate and the same rules as all others, but do not leave the network of AWS. So the test does not
  show whether the internet before it works.
- **The source of the test logs is `mekashi_test`.** Nobody can add a source with such a name. One condition where every query reads its tables hides it,
  so it is in no search, no count and no comparison. No rule looks at it. Its raw files go after a day. Its events stay in the table: a tiny row a minute, only
  while others send.
- **The credential is made by `add-source`**, when it is run for the first time, and is never printed. OpenTofu only creates an empty secret, because
  everything that it writes into a secret is also in its state.
- **Once there are accounts, the source belongs to the one of the operators.** With fair queues its logs overtake those of a busy customer. So they
  measure the system, and the notes of each source measure what one customer waits for.

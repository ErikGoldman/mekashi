# Handoff: Budget

## What works

- `CostRecorder` is the interface `Budget`, for everybody who pays for something.
- `RegisteredModels` in the crate `model-gateway` is the interface `ModelGateway`. The crate `anthropic-models` in `adapters/` asks
  Claude. Its tests use a server of their own. **Nobody has tried it with the real API yet**, because that costs money.
- `CostCounter` is a stage that writes the cost log, counts, and alerts people.
- The local page registers models, assigns them, and shows what each one cost. A pretend model answers from a
  fixed rule and costs nothing.
- **A person can set a limit for a day.** At that amount the work pauses until midnight UTC, and a red notice says so.
- The local page sets budgets, shows what was spent, and can pretend a cost.
- Tests run the finished program V1 with counters that race. The chaos test disturbs every call.

## Known limits

- **On AWS, only the running copies and the AI models are counted.** Storage, queues, the database, the load balancer, the endpoint and the short
  runs of the jobs are missing. So the real bill is higher than the total, and the limit comes late. A load test must show by how much.
- **A copy is counted in steps of 10 cents**, by prices in the settings of OpenTofu that a person must keep right. What was not counted yet is
  lost when `scale` stops.
- **If more comes every day than the limit pays for, the rest waits longer and longer.** After 14 days a queue forgets it. The raw files stay,
  but nothing reads them by itself. People get an e-mail long before, once work waits for an hour.
- **During a pause no silence is told**, because logs can be among those that wait. It is told once the work has caught up.
- **A clock that is far ahead moves the totals to a later day.** Then costs of today count for that day.
- **A percent that was told is not told again** if somebody changes the amount on the same day.
- **A crash between a paid answer and its record loses the cost.** The bill of the provider then has more than `cost_log`.
- **A change of an assignment is only in the log of the process**, not in a table.
- Claude Opus 5.6 needs an account that keeps data for 30 days. The API refuses other accounts.

## What does not exist yet

| Missing | Waits for |
| --- | --- |
| The cost of queries. Local queries cost nothing | The cloud query engines (H) |
| A comparison with a real bill | A person with an account |
| Other providers | Nobody asked for one yet |

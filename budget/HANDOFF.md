# Handoff: Budget

## What works

- `CostRecorder` is the interface `Budget`, for everybody who pays for something.
- `RegisteredModels` in the crate `model-gateway` is the interface `ModelGateway`. The crate `anthropic-models` in `adapters/` asks
  Claude. Its tests use a server of their own. **Nobody has tried it with the real API yet**, because that costs money.
- `CostCounter` is a stage that writes the cost log, counts, and alerts people.
- The local page registers models, assigns them, and shows what each one cost. A pretend model answers from a
  fixed rule and costs nothing.
- The local page sets budgets, shows what was spent, and can pretend a cost.
- Tests run the finished program V1 with counters that race. The chaos test disturbs every call.

## Known limits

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

# Budget: decisions

- **A budget only counts and alerts.** It never blocks, delays or degrades work.
- **The spending limit is something else, and the only thing that pauses work.** It is off until a person switches it on. The spec has
  only budgets. The person who owns this project asked for both.
- **At the limit, logs are still accepted, written to raw files and marked, and alerts that wait still go out.** Everything else pauses:
  parsing, saving, detection, investigations, and the checks, which would find that everybody is silent.
- **There is a limit for a day, and none for a month.** Queues keep a message for 14 days at most, and a pause at the start of a month
  could last longer.
- **The cost counter tells people when the limit is reached**, before it stores the totals. Whoever lowers the limit below what was
  already spent gets no alert, because the page says it at once.
- **If nobody can read the limit, the work goes on as before.** A broken database must not hide an attack.
- **What was already begun is finished.** So a day can cost a little more than its limit.
- **Whoever pays sends the cost to a queue** and goes on. A counter reads the queue. So a slow database never holds up
  the work that was paid for.
- **Each cost counts for up to three budgets**: everything, its stage, and its source.
- **The proved program V1 adds up and decides about alerts.** `core/PROPERTIES.md` has what is proved.
- **The row for `cost_log` is handed over before anything is counted.** If that fails, the cost is not counted yet,
  and the message comes again.
- **The alert goes out before the totals are stored.** The other order could lose it. A repeated alert has the same ID.
- **Totals change only if nobody else changed them** since they were read. If somebody did, the counter reads again.
- **A cost can count twice** if a counter stops at the wrong moment. That makes an alert early. `cost_log` has each cost
  once, so charts and bills are exact.
- **A late cost counts for the day that the totals are in.** Totals never go back to an older day.

## Models

- **Everybody asks models through `RegisteredModels`.** It takes the models that a person assigned to the task, asks the
  proved program V8 which of them may be used, asks that one, and records the cost.
- **The second model of a task is used** if the first one is down, disabled, not able to do the task, or too expensive for this
  question. It is not used after a question that may have been paid.
- **What a lost answer may have cost is subtracted** from the limit of the question before the second model is asked. If too little
  is left, the caller hears that nobody answered. So one question never costs more than its limit.
- **`can_ask` says whether a model is there, for free.** Work that waits asks it first, so it does not use up a try.
- **A question is sent once.** The SDK does not retry, because a retry that nobody knows of hides a payment.
- **The registry holds the prices.** They are not read from the provider, so a person must keep them right.
- **The most tokens are guessed from the bytes of the question**, plus 5,000. That is more than any question needs, so a call
  can be refused as too expensive that would have been cheap enough.
- **A question can let the provider read the web**, within limits for searches, pages and the length of a page. The provider sends the text of each page with the
  answer. The most tokens are then the whole question again for each step, so the limit of such a question is far above what it usually costs.
- **Saving an assignment asks each model a small test question**, which costs a little with a real model.
- **A new model may not receive log content** until a person allows it. Without that it gets no task that sees logs.
- **Anthropic may not choose another model for us.** Its API can answer with another model when the asked one refuses. We leave that
  off, because nobody registered that model, set its price, or allowed it to see logs. A refusal is a failed answer.
- **Without a usable model** the work is skipped, and people get one alert a day for each task.
- **A model on the same machine is reached without the proxy**, and may use HTTP. Everything else needs HTTPS.

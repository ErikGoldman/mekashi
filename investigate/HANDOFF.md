# Handoff: Investigation

## What works

- `CaseIntake` reads the queue of case requests and puts each case on a list in the key-value store.
- `Investigator` takes the cases that are due, the highest score first. Call it every few seconds.
- The local page shows how far each case is, its report, and each piece of evidence down to the rows. The pretend model
  investigates with a fixed rule, for free.
- The tests run two investigators at once on the finished program, with random errors and crashes. They check that every
  claim has saved evidence and that no case costs more than its limit. The chaos test does the same in the whole pipeline.
- A test of the local pipeline runs a query on every column that the model hears of, with the real query engine.

## Known limits

- **Nobody has tried it with a real model yet**, because that costs money. How good the reports are is unknown.
- **After $5 a case gets only unfinished reports**, at most one an hour while it still changes.
- **A provider that does not answer costs the case $1 of its limit**, because nobody knows whether it was paid. The case is
  tried again an hour later.
- **A query that fails or is cancelled counts as $0.10.**
- **A crash after saving a report and before the end** gives a second report and alert an hour later.
- **What a merged case has spent does not move** to the case that it became part of.
- **The model sees logs** through its queries, so it needs the permission to receive log content.
- **Investigations run one after the other.** A second investigator can run beside the first.
- **It writes no counts for the trends.**

## What does not exist yet

| Missing | Waits for |
| --- | --- |
| Scores of a real model for the 50 incidents in `verify` | A person who agrees to their root causes, a key and a budget |
| Fast queries over months of events | The value index (H) |

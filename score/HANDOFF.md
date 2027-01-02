# Handoff: Scoring and cases

## What works

- The scorer, run by the proved program `core/scorer`. It handles one message for each signal.
- The group reviewer, run by the proved program `core/group_reviewer`, and the case opener for what it escalates.
- The verdict recorder closes cases with the proved program `core/case_status`, and new signals open them again.
- A person changes the window and the limits for everything or for one type of entity, and marks common entities, on the local page.
- `group_reviews` and `case_history` are stored in Iceberg tables. The local page shows cases, their signals and
  history, and the groups without a case, with the verdict of the model.
- The tests run several scorers at once, make their calls fail or crash at random, and work out by themselves
  which cases there must be. The chaos test does the same with the whole pipeline.

## Known limits

- **A popular entity is slow.** Every signal rewrites the record of its group, one after the other. The spec wants
  updates in batches, which this does not do yet.
- **After a change of the window, old and new groups can overlap.** Signals from before the change stay where they are, so an
  attack in progress can be split. If a window of the old and of the new length start at the same time, they are one group.
- **Records of old groups are never deleted.** They need a time to live that is longer than any repeated message
  and any late event.
- **Everybody who shares a group shares a case.** A host with many users pulls unrelated signals together. Marking it as
  common only halves its score.
- **Reviews run one after the other.** A second reviewer can run beside the first.
- **After the first model is assigned, a waiting group can take five more minutes**, because the try without a model counts as one.
- **A crash after a paid question and before its result** costs a second question five minutes later.
- **A failed answer and "not reviewed yet" have the same row** in the table if the score is the same. The page shows the newest reason.
- **A case never splits.** A closed case opens again with each new signal, so a noisy entity comes back every day. A rule with
  too many false alarms has to be changed, because no verdict silences it.
- **A closed case can lack the change "closed" in its history, in a very rare case.** The chaos test saw it once in 2,100 runs (`CHAOS_SEED=2035` at
  commit 6b5de6a, `judging.rs`), and the seed alone does not repeat it. The likely reason: the key of a change has the time of the verdict and not its trace. So if
  two people judge a case in the same millisecond, and a new signal opens it in between, the second "closed" counts as a copy of the first. The case itself is right.
- **A verdict teaches nothing yet.** It is stored with the history, so that rules and models can be measured later.
- **A signal that fails 20 times waits for a person.** One signal needs about 40 calls, so a long outage can cause that.
  Its group is still visible if it was counted.

## What does not exist yet

| Missing | Waits for |
| --- | --- |
| A page for customers. The local page has all settings, and is a tool for developers | The console (L) |

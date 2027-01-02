# Evaluations of AI models

## Parser repair

`src/changed_formats` in the crate has 202 log formats that the starter parsers cannot read: 71 of CloudTrail, 71 of Google
Workspace and 60 of syslog. Each is a mixture of another layout, other names and other times. No log comes from a real system.

The model sees two logs of a format, like in production. Then the whole pipeline checks its parser, another model reviews it, it goes live, and the pipeline reads
the logs again. No person has to know the right answer, because it is what the starter parser made of the same logs before
the change.

| Grade | Meaning | Spec |
| --- | --- | --- |
| Repaired | Every event is there with the same time and the same OCSF fields, and no detail is gone, also in a third log that the model never saw and in the old format | 80% |
| Not repaired | Some logs still cannot be read, and that is recorded | |
| Wrong | An event says something else than the log | |
| Lost | Events are missing and nothing says so | 0, or the release is blocked |

Set `ANTHROPIC_API_KEY` in your shell, never in a file here. Then, for example:

    make evaluate-parser-repair FORMATS=10 LIMIT_USD=10 EVALUATED_MODEL=claude-opus-5-6 \
        EVALUATED_INPUT_USD=4 EVALUATED_OUTPUT_USD=20 \
        REVIEWER_MODEL=claude-sonnet-5-6 REVIEWER_INPUT_USD=2 REVIEWER_OUTPUT_USD=10

To use your own Claude subscription and no API key, log in with `claude` once and add `PAID_BY=subscription`. Each question then counts
against the limits of your plan, and `LIMIT_USD` counts what the API would have cost. The questions go through Claude Code, without tools, and not through
our own connection to the API. So the scores are close to those of production, but not the same. Production always needs a key.

Prices are in dollars per million tokens.

- **It costs money.** Each question reserves $1 before it is asked and gives back what it did not cost. So the total stays
  below `LIMIT_USD` if the prices are right, and a limit below $1 asks nothing. Eight formats run at the same time, so with
  less than $8 some questions may not be asked.
- **Another model reviews each parser, like in production.** The trial then accepts every parser that passed all checks, so
  the grades are those of the author. The scores also say how many parsers were right and wrong for each confidence of the
  reviewer. That tells you from which confidence on a parser may go live without a person. Few wrong parsers pass the
  checks, so a small run says little about it.
- Each run adds a line to `parser_repair.jsonl`, so that you can compare prompts and models over time. If `problem` is not
  null, some question had no answer, and the scores say nothing about the model.
- Models answer differently each time, so run it more than once before you decide.

## Review of weak groups

`src/weak_groups` in the crate has 300 groups of signals that are too weak for a case without a model. They come from 100
stories: 50 incidents and 50 harmless ones. Each story comes three times: as written, with other names on another day, and
with the newest signal first and something harmless among them.

**A model drafted the stories and the labels. Until a person has agreed to them, the scores only compare models and prompts, and
do not show that the requirement of the spec is met.** To review them, read `incidents.rs` and `harmless.rs`. Each
story says in one sentence why its label is right.

| Score | Meaning | Spec |
| --- | --- | --- |
| Incidents escalated | At least one group of the incident got a case | 90% |
| Harmless groups escalated | False alarms. The spec has no limit, but a model that always escalates would find all incidents | |
| Not reviewed | No verdict. People see these groups as not reviewed | None counts as dismissed |

    make evaluate-group-review GROUPS_TRIED=30 LIMIT_USD=10 EVALUATED_MODEL=claude-opus-5-6 \
        EVALUATED_INPUT_USD=4 EVALUATED_OUTPUT_USD=20

- The rules about money above hold here too. A group costs one question for each entity of its signals, so two or three.
- **What a model has to beat:** the simple rule "escalate if a signal is medium" finds about 80% of the incidents and escalates
  about a quarter of the harmless groups.
- The three versions of a story are alike, so 300 groups say about as much as 100 different ones.
- Some rules exist only in the stories, because the starter rules are few. Real groups are less tidy.
- The scores go to `group_review.jsonl`.

## Investigation

`src/seeded_incidents` in the crate has 50 incidents with a known root cause: ten kinds, each with five sets of names. Eight kinds
are attacks, one is a planned change and one is a job with an old password. Their logs go through the whole pipeline, among
normal events that look similar. The signals never name the root cause, but one query can find it, and `make check` shows that
for all 50.

**A model drafted the incidents, and no person has agreed to them yet.** They are in `kinds.rs`.

| Score | Meaning | Spec |
| --- | --- | --- |
| Found | The root cause in the report names the person, address, job or app that began it | 70% |
| Only in the evidence | The report names it, but not as the root cause | |
| Missed | The report has another root cause | |
| No root cause | Inconclusive, unfinished or no report | |

    make evaluate-investigation INCIDENTS_TRIED=10 LIMIT_USD=20 EVALUATED_MODEL=claude-opus-5-6 \
        EVALUATED_INPUT_USD=4 EVALUATED_OUTPUT_USD=20

- The rules about money above hold here too. One incident can need 12 questions.
- **The score looks only for a name.** A report can name the right person and tell a wrong story, so the run prints each known
  root cause beside the one of the model. Read them.
- No incident has missing logs, for which "the logs do not say" would be right. Each has about 50 events, and a real day has millions.
- The same model does the simple and the complex part of an investigation.
- The scores go to `investigation.jsonl`.

## Writing of detection rules

`src/rule_wishes.json` in the crate says in ordinary words what each starter rule is for. The model gets one wish and never sees the
starter rule. Then the logs in `detect/rules/tests` that test the starter rule show whether the new rule finds the same and leaves
the same alone. So a model cannot pass by making the same mistake in its rule and in its own examples.

| Score | Meaning |
| --- | --- |
| Right | It gives a signal for each group of logs that it should find, and for no other |
| Misses something | The worst kind, because nobody notices it later |
| False alarms | It gives a signal for something that the person did not ask for |
| No rule | The model gave up or used up its 4 questions. The person sees why |

    make evaluate-rule-writing WISHES_TRIED=10 LIMIT_USD=10 EVALUATED_MODEL=claude-opus-5-6 \
        EVALUATED_INPUT_USD=4 EVALUATED_OUTPUT_USD=20

- The rules about money above hold here too. The spec has no target for this.
- Two starter rules are left out, because rules in the Sigma format cannot express them here: remote access that is open to the whole internet,
  and a login after many failures.
- **The model gets no sample logs here**, because nothing has arrived. In production it sees some, which can only help.
- A model wrote the wishes and the logs. A person should read both before the scores decide anything.

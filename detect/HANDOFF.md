# Handoff: Detection

## What works

- The detector, run by the proved program `core/detector`. It handles one message for each raw file whose events are
  stored.
- 36 starter rules in `rules/` for AWS, Google Workspace and Linux. `rules/README.md` lists them, with what ordinary work sets
  each off. 16 are high, 9 medium and 11 low. The low ones give the search for slow attacks something to count. Four are the golden ones.
- Each starter rule has tests as data, in `rules/tests/`.
- A rule can count events of one kind, such as ten failed logins. It gives one signal for each window and group.
- Rules that people write in the Sigma format, for AWS CloudTrail, Google Workspace and Linux. A Sigma correlation of the type `event_count` counts
  events, such as 20 refused calls from one address in an hour. On the local page a person tries a rule on the events of
  the last 24 hours, saves it, changes it, and switches any rule off. The next raw file is checked with the new rules.
- A rule has tests, which are parsed events that must give a signal and some that must give none. `RuleTrials::test` runs them through the detector's
  program. All 36 starter rules have some.
- The page lists the types of logs with their fields, and AI finds example logs on the web. The crate `log-guide` does both, and checks what the model says.
- AI writes a rule from what a person says in their own words, and changes an existing one, on the local page. The rule comes with example
  logs, which the real parser and the detector's program check. Nothing is saved until the person saves it. Claude Opus 5.6 got 34 of 34 made-up wishes right
  on 2027-01-01, for about $0.10 each. A model wrote the wishes and the logs, so real wishes will be harder.
- Signals and their entities are stored in Iceberg tables, and the local page shows them.
- The silence check, decided by the proved program V13. On the local page a person says who should send logs.
- The daily search for slow attacks, decided by the proved program V36. The local page shows what it found.
- The import of a list of machines that should send logs, on the local page. The same list can come again and again.
- The check of how much each source sends, decided by the proved program V37. The local page shows what it found.
- The search for machines that are never up to date, decided by the proved program V43. It runs every hour, and the page
  shows each of them with the likely cause.
- The chaos test works out by itself which signals there must be, and compares.

## Known limits

- **A late event can cause a second signal** for the same attack, if it belongs to the
  match. The ID of a signal is made from its events.
- **Ten failed logins around a full hour can go unnoticed**, because windows do not overlap: five before and five after are
  too few for both.
- **The starter rules were never tried on logs of a real company.** Six of them read fields of which the documentation has no example.
  `rules/README.md` names them.
- **An event without a value in a field of `group-by` is not counted.** Sigma does not say what should happen.
- **An alert can be about a match that is not stored.** It goes out first, so that nothing delays it. If the detector
  stops then and a late event changes the match, or a new parser finds another time in the log, only the changed match is stored.
- **An alert waits if the detector cannot read the new files or its notes.** The message is tried again.
- **One copy of the detector handled 25,000 events a second** on a developer's machine, 2,000 users at once, with a database in memory. More
  copies share the work. The biggest part of the time goes into turning rows into events and into one question to the program for each group.
- **A very busy group without a match can slow its detectors down.** A rule such as "a login after many failures" writes notes for each batch
  until the login comes. Above about 1,000 KB a second for one group, the database refuses some, and the messages are tried again.
- **If our own pipeline is behind, silences are told later.** The check compares a sender only with logs that were already seen, so nobody looks
  silent because of a queue. But a machine that really stopped is noticed only once the pipeline has caught up.
- **A log that later ones overtook can still make its machine look silent.** Each step only notes its newest log. So if the message of a single
  file fails again and again while later files of the same source and part pass it, nobody waits for it. That hurts only a machine
  whose only log in all of its time is in that file. To note each file would cost a write for each, and the database cannot delete.
- **A file that no detector can read holds up the silences of its source's machines**, if it is the newest of its part. That ends with the next
  file of that part, or after 14 days. The silence of a whole source does not wait for it. Operators hear of the dead letter.
- **If nobody could note that a log is on its way, it is not waited for.** The endpoint takes the log all the same, and writes a warning.
- **If a sender is retired before its signal was sent, that signal is dropped.**
- **A silence is noticed up to a minute late**, because the last arrival is known to the minute.
- **The detectors read the list of expected senders again every minute.** It is one list for all, so a very long one costs each
  of them memory and time.
- **The names in an inventory must be those in the logs.** `web-1` and `web-1.example.com` are two machines, and the one that
  never logs looks silent. A list can have 5,000 machines.
- **Of a raw file that names more than 1,000 machines, only the gaps of some are noted**, and the log says how many were
  left out. Whoever writes logs chooses the names, and each new name costs a write.
- **The check for late machines reads one record for each machine**, and keeps all of them in memory. That is fine for
  hundreds of thousands. For more, each source should be a task of its own.
- **A machine that is late but sends in fewer than 3 hours of 3 days is not flagged**, because nobody can tell yet.
- **A source lists 500 late machines at most.** Those beyond that are only counted, and can give another alert each day.
- **One slow attack can give several signals**, such as one about the address and one about the user. They share no
  entity, so they do not lead to one case.
- **The same weak signals can count again a week later**, because the search looks back 30 days. So one attack can give
  about four signals.
- **A drop that lasts longer than a week becomes the usual volume.** Until then there is one signal a day.
- **A drop can be hidden by one quiet day** in the week before, because it must be below all of them.
- **A holiday looks like a drop**, and if our own pipeline is more than 10 minutes behind, so does every source. This check does not
  know yet how far the pipeline is.
- **A source with fewer than 100 logs an hour is never compared.** The silence check is for those.
- **A new or changed rule does not look at old events**, also not if they are in the window of a new one.
- **Logs of one attack that arrive more than 10 days apart are no match.** The notes about the first ones are gone by then.
- **If a message is repeated after a rule changed, there can be two signals** for one match, one for each version.
- **Trying a rule reads all events of the source of a day.** A large customer needs another way.
- **A Sigma rule can get an event a little differently from the log.** The parser gives the root user the name `root`, and a
  role the name of the role. CloudTrail itself leaves the user name out for both.
- **Sigma rules can only be for CloudTrail, Google Workspace and Linux** until somebody writes a file in `sigma/` for another source.
- **Changes of rules are not part of the chaos test.** The proof covers them, and the tests of this crate try them.

- **AI can be wrong about a name in both the rule and its examples.** Then all checks pass, and the rule finds nothing. The page shows what it would have
  found in the last 24 hours, and the model has to say what it is not sure of.
- **No real model has looked for an example log yet.** Only its checks were tested, with planned answers and by hand with pages of AWS and Google. Each search by a real model costs money.
- **The `claude` program cannot stand in for it**, because it does not give the text of the pages.
- **A page with many events can be cut off** after about 60 KB. What comes later counts as not on the page. PDFs count as empty.
- **Types of logs without a parser are not in the list.** Okta is one.
- **A test is only as good as its fields.** If somebody writes a field by hand that the parser never gives, the rule passes and never fires. Starter rules are
  checked against our parsers, and rules of people are not.
- **A parser that moves a field breaks rules without a word**, unless a test of the parser has such a log. Tests of rules cannot see it.
- **The events in tests are kept until somebody removes them**, also in the history of settings. Real ones can have names and addresses in them.
- **The page waits for the answer**, which can take minutes. If a person closes it, the answer is lost although it was paid.

## What does not exist yet

| Missing | Waits for |
| --- | --- |
| Other Sigma correlations: different values, or several rules in some order | A rule that can say this, and a proof of what a match is |
| A program that reads an inventory by itself, every day | A decision about which inventory comes first |
| Rules about what never happened before, such as a login from a new country | A memory of what each user did |
| Rules about a policy that lets everybody in | A parser that reads the policy, which is JSON inside a text |

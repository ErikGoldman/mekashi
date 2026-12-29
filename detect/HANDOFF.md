# Handoff: Detection

## What works

- The detector, run by the proved program `core/detector`. It handles one message for each raw file whose events are
  stored.
- Seven starter rules in `rules/`. Four are the golden ones: CloudTrail was stopped, a root login without a second factor,
  a login that Google calls suspicious, and an SSH login after many failures. Three are weak and give the search for slow
  attacks something to count: a failed console login, a list of all users and policies of an account, and a new access key.
- Rules that people write in the Sigma format, for AWS CloudTrail. On the local page a person tries a rule on the events of
  the last 24 hours, saves it, changes it, and switches any rule off. The next raw file is checked with the new rules.
- Signals and their entities are stored in Iceberg tables, and the local page shows them.
- The silence check, decided by the proved program V13. On the local page a person says who should send logs.
- The daily search for slow attacks, decided by the proved program V36. The local page shows what it found.
- The check of how much each source sends, decided by the proved program V37. The local page shows what it found.
- The chaos test works out by itself which signals there must be, and compares.

## Known limits

- **A late event can cause a second signal** for the same attack, if it belongs to the
  match. The ID of a signal is made from its events.
- **An alert can be about a match that is not stored.** It goes out first, so that nothing delays it. If the detector
  stops then and a late event changes the match, only the changed match is stored.
- **An alert waits if the detector cannot read the table.** The message is tried again.
- **Each look reads all events of the source in the window**, and `events_current` reads the whole table for that.
  This is too slow for a large customer. The value index does not help, because it needs one known entity.
- **If our own pipeline stops, everybody looks silent.** The check cannot tell a machine that stopped from logs that
  wait in a queue. Then each sender gets one signal.
- **If a sender is retired before its signal was sent, that signal is dropped.**
- **The query for the last arrival reads the whole table**, once for each sender.
- **One slow attack can give several signals**, such as one about the address and one about the user. They share no
  entity, so they do not lead to one case.
- **The same weak signals can count again a week later**, because the search looks back 30 days. So one attack can give
  about four signals.
- **A drop that lasts longer than a week becomes the usual volume.** Until then there is one signal a day.
- **A drop can be hidden by one quiet day** in the week before, because it must be below all of them.
- **A holiday looks like a drop**, and if our own pipeline is more than 10 minutes behind, so does every source.
- **A source with fewer than 100 logs an hour is never compared.** The silence check is for those.
- **A new or changed rule does not look at old events by itself**, except those in the window of a new one.
- **If a message is repeated after a rule changed, there can be two signals** for one match, one for each version.
- **Trying a rule reads all events of the source of a day.** A large customer needs another way.
- **A Sigma rule can get an event a little differently from the log.** The parser gives the root user the name `root`, and a
  role the name of the role. CloudTrail itself leaves the user name out for both.
- **Sigma rules can only be for CloudTrail** until somebody writes a file in `sigma/` for another source.
- **Changes of rules are not part of the chaos test.** The proof covers them, and the tests of this crate try them.

## What does not exist yet

| Missing | Waits for |
| --- | --- |
| Rules that count events, written by users | A form for it on the page. Sigma has none that everybody uses |
| Tests that belong to a rule, and history of who changed it | The console (L) |
| Import of who should send logs from an inventory | A decision about which inventory comes first |
| Weak rules for Google and SSH | A rule that counts events of its own kind, such as ten failed logins. One signal for each failed login would be too many |
| Sigma for Google and SSH | A file with the names of their fields |

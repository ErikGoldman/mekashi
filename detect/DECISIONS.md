# Detection: decisions

- **The proved program `core/detector` decides, and Rust carries it out.** Rust answers its calls in
  `src/detect_services.rs`. `core/PROPERTIES.md` has what is proved.
- **A rule is data in one JSON form.** Starter rules are files in `rules/`, and those of people are in the database. A
  rule says what an event must have, with `all`, `any`, `not`, `fields` and `one_item`, and optionally how many other events must come
  before it in the same window. There is no code in a rule, so an AI can write one safely later.
- **A Sigma rule is translated when a person saves it.** The original text is kept beside it, so that it can be changed.
- **A Sigma rule is taken over as a whole or refused** with the reason. One that lost a part would look for something else
  without telling anybody. Regular expressions, address ranges and the old way to count are refused, and so are words anywhere in a log
  of AWS or Google. Of the
  correlations, only `event_count` with a lower limit is taken over, because our rules can say nothing else.
- **`sigma/` says where the fields of a log are in our events**, one file for each source. If a starter parser changes, its file must
  change too, and a test compares them. The CloudTrail parser leaves a field that it does not know under `unmapped`, so a rule can name
  any. For Google and Linux a rule with an unknown field is refused, because it would never find anything and nobody would notice.
- **Sigma rules for Google use the names of the Reports API**, such as `eventName`, and `parameters.NEW_VALUE` for a parameter. A rule
  that says `eventService` is refused. That field is in Google Cloud's copy of these logs, and we do not read that copy.
- **`one_item` asks for several things of the same item of a list.** A firewall change can open the web to everybody and SSH to one
  office. Without it, a rule would take the port from one and the address from the other.
- **The detector reads only new files, and never searches the table.** The message of a commit names the files with the new events, and
  these never change. What a rule has to know of older events was written down when they were new. So the work grows with the new logs
  alone, and not with what is stored already. Before, every read went through the IDs of all events of the day.
- **Each batch reads the rules anew**, after the events of all its raw files and before it counts. The proof needs
  this order, and `src/look.rs` keeps it.
- **Rules that count have a running count and notes for each group and window** in the database, such as the failed logins of one address
  in one hour. A note has what a match needs of each event: its role, time, ID and entities. A detector writes its note, then adds to the
  count, and reads the notes of all only if the sum says that there can be a match. Whoever adds last finds all notes. So any number of detectors can
  share the work.
- **Two parsers can read one log differently.** The newer version of an event counts. If a newer parser takes an event out of a group,
  the older version stays in its notes, so a signal can have an event that the table has no more.
- **A count can be too high, and never too low.** A message that comes twice counts twice, and then a group is read for nothing. A
  count that is always right would need a list of all events.
- **Once everybody knows of a match, its group is not read again** in that window. An attack that goes on gives one signal for each
  window. Before, a late log that was older than the match gave a second signal about the same thing.
- **A rule finds what arrives after it was saved or switched on.** Nobody wrote down the older events for it. The trial before saving shows
  what it would have found in the last 24 hours. Before, the detector read the table for a day to close this gap.
- **What the counts and notes cost has a budget of its own**, `running_counts`. People hear of it at 5 and 10 dollars a day until they choose
  another amount. Whoever tries millions of made-up names makes a count for each, and nothing else would show that.
- **Counts and notes stay for 10 days** after their window, or after they arrived if that is later. So logs of one attack that arrive more
  than 10 days apart are no match. They come at most 7 days late, unless a person allows more.
- **One group is one partition in the database, and that takes about 1,000 small changes a second.** Each batch adds all its events of a group
  at once. Once a detector knows that everybody has heard of a match, it writes nothing more about the group. So a rule that only counts is
  quiet soon after its limit, however long the attack goes on.
- **A group that has enough events is read whole.** If an address fails a million times and then logs in, the detector loads a
  million short notes once. Notes about only the first failures would be enough, but then a newer parser that moves one of them to another time
  could hide the match, and the proof in `core/detection_seam` would not hold.
- **A changed rule gets the next version, and no rule can be deleted**, only switched off. Otherwise a version could mean two
  things, and the ID of a signal would too.
- **A trial runs the detector's proved program**, with services that only note what it finds. So a trial cannot differ from
  what happens later, and nothing in Rust says a second time what a match is.
- **A counting rule looks at one day at most**, because a trial does.
- **A rule with more than 100 matches in the last 24 hours is not saved.** Each match is a signal, and too many would hide the
  others. The number is a first guess.
- **No rules of others come with this**, because the public collection has a licence of its own. The starter rules are written from the
  documentation of AWS and Google and from the source code of OpenSSH, sudo and shadow.
- **A starter rule about something that was done ignores refused attempts.** Before, a user without the right could cause the alert
  "Someone stopped CloudTrail". A rule of its own finds refused attempts to turn off a protection.
- **The severity of a starter rule depends on how often it is right.** What an admin or a new machine does every day is `low` and only
  feeds the search for slow attacks. `high` is for what a person should look at even if an admin did it. `rules/README.md` says for
  each rule what ordinary work sets it off.
- **Each starter rule has logs that it must find and similar ones that it must leave alone**, in `rules/tests/`. The starter parser and
  the detector's own program read them, and a rule without both kinds fails the test.
- **An SSH log that says `message repeated 5 times` counts once.** A rule counts events, and one log is one event. The number is in
  `count`.
- **A window starts at a multiple of its length.** So each detector puts an event into the same window, whenever it
  looks. An attack across the edge of two windows can stay below the limit in both.
  Windows that slide would find it, but need another proof and more reads for each count. The owner of the project chose the simpler
  form.
- **The events of an attack can come in several raw files**, and the message names only one. So the detector reads the notes of the groups
  that the new events are in.
- **The same match has the same signal ID.** It is made of the rule, its version, the window, the entities and the
  events that the signal names. So a repeated message repeats the signal, and later stages drop it.
- **A signal goes to its table before Scoring hears of it.** The other order can leave Scoring with a signal
  that nobody stored, if a late event changes the match between two tries.
- **Mandatory alerts go out first**, for all matches of the message.
- **A person lists who should send logs**, as an `ExpectedSender`: a machine, or any log of a source. The spec leaves
  open which inventory comes first, so the import takes what each of them can export: a list of names. A program that reads
  a certain inventory can call `import_inventory` with the same list.
- **An import retires nobody.** It says who is watched and not in the list. A list can be incomplete, and an attacker could
  take a machine out of it. It also never resets how long a machine has been silent.
- **One bad line refuses the whole list**, because a table with other columns would give wrong names.
- **Silence is measured by arrival**, and not by the time in a log, because the clock of a machine can be wrong. It
  is when the endpoint received the log.
- **Whoever handles a new log notes the arrival**, so the check reads one small record for each sender, however many events
  are stored. The batcher does it for a source, because a log that nobody can parse is a log too. The detector does it
  for the machines on the list. The note has the end of the minute, so that a sender costs one write a minute, and nobody
  counts as silent too early.
- **Nobody is called silent because of what goes wrong here.** A sender is compared with the time up to which the logs of its source are known,
  and not with the clock. The endpoint, the batcher and the detector each note the newest log that they are finished with. If a step is
  behind the one before it, the logs are known up to where it is. There is no state "outage" that somebody has to switch.
- **The notes are for each part of the tables**, because different workers can be busy with the parts. One that is stuck would be hidden by the
  others.
- **A source as a whole only waits for the batcher**, and a machine also for the detector, because only the detector knows from whom a log is.
- **Also a raw file without events is noted**, so a file that no parser understands holds up nothing. The message about the commit
  therefore names the source and the time of its newest log.
- **The arrival is noted before the progress, and read after it.** In any other order the progress could promise an arrival that nobody sees.
- **The notes have minutes.** Each process writes at most once a minute for a source, a step and a part. So the logs of the last minute of a step
  that is behind do not count as known.
- **A note goes after 14 days**, as long as a queue keeps a message. So a log that is lost for good does not hold up its source for ever.
- **While nobody can reach the endpoint, nobody is silent either.** The test logs show it, see `deploy/DECISIONS.md`. After that, each sender has its whole time
  again. A silence that was told before goes on and is not told twice.
- **If nobody tests the endpoint any more, that counts as closed after 5 minutes.** Otherwise everybody would look silent when the whole system starts again after a
  break. Silences are then told later, and operators hear of it at once.
- **A silence is stored before its signal is sent.** Its two times are part of the signal's ID, so a check that is
  repeated gives the same signal.
- **A silence is a medium signal of the rule `nothing_arrives`.** Alone it opens no case. With one
  other strong signal about the same machine it does.
- **The search for slow attacks counts signals in Storage's table**, and only those of severity `low`. Its own are `medium`,
  and it leaves them out by name too.
- **A slow attack is a medium signal**, like a silence. Alone it opens no case, but the model that reviews weak groups sees
  it. A stronger one would start an investigation each week for everybody who often forgets a password.
- **It names no events**, because it is about signals. The local page says how many there were.
- **A signal names at most 1,000 events**, the newest ones before the match. It does not say if there were more.
- **A machine is never up to date if even its newest log is old in every hour** in which it sends something. One current hour
  is enough to leave it alone, so a machine that was offline is not reported once it has caught up. V43 decides.
- **The detector notes the gaps when logs arrive**, so the check never reads the events. A machine has one record with the
  smallest gap of each hour of three days, in whole minutes. It costs about one write an hour.
- **The gaps also say what is likely wrong**: a gap that never changes is a clock or a time zone, one that grows is a machine
  that writes faster than it sends, and one that changes is a machine that collects logs and sends them later.
- **This is an alert of low severity and no signal.** Nobody attacked. But rules can be blind there, so people must know. One
  source gives at most one alert in 24 hours, because one mistake often makes many machines late. The alert only says how
  many there are, and the page names them.
- **If the source is late as a whole, its machines are not listed.** There is one thing to repair.
- **The time in the log counts, even if the event has the time of arrival.** Otherwise every machine of such a source would
  look current.
- **A sudden surge of logs is a mandatory alert**, so people hear of it within about 20 minutes: the check runs every 10 minutes, and logs of the
  last 10 are not counted yet. The alert says what a day at that rate costs more, at the average cost of a log in the last 7 days.
- **A new source raises no such alert**, because nobody knows what is usual for it. Budgets and the spending limit still count what it costs.
- **A file that names too many machines is an alarm**, because then nobody knows how late some of them are. Whoever can send logs can also
  invent names.

## Tests of rules

- **A rule has tests: events that must give a signal, and events that must give none.** Many rules are for something that has never happened, such as
  that CloudTrail is turned off. Then the last 24 hours say nothing about whether the rule works.
- **The events are parsed ones, not logs.** A source can change the format of its logs, and a field can be added. The fields that are there stay the same, so
  rules and their tests go on. Whether a parser makes the right fields of a log is a question for the tests of the parser.
- **A person can paste a log to get the fields**, because nobody wants to write them all. The log is not kept.
- **The detector's own program decides**, as it does for real events.
- **A rule that fails a test is not saved.** One without tests is, and the page says so. To force people to write tests would bring tests that say nothing.
- **Starter rules, rules of people and rules of AI have the same kind of tests.** AI writes examples as logs, so that it cannot make up fields that no log
  gives. The parser makes events of them, and these become the first tests of the rule.
- **The fields in the tests of starter rules must come from our own parsers.** `parsers/starter/samples` has logs with their fields, and both sides are checked
  against it.
- **Tests are stored apart from the rule**, because the detector reads the rules again and again and never needs them. They are saved first. If the rule
  then cannot be saved, the old one still works, and the tests show that it does not fit.
- **All tests of a rule have at most 100 KB.** The history of settings has the old and the new ones in one record.

## Example logs from the web

- **A model looks on the web for a log that never arrived here, and our code says how sure that is.** What a model says about its own certainty counts for
  nothing. The provider sends the text of every page that it opened, and the model cannot change that text.
- **Documented** means: an official page was opened, a quote of the model is on it letter by letter and has the text that says what happens, and every field of the log is
  on an opened page or known to our parser. **Partly** means that the page is not official or a field is unknown. **Everything else is a guess.**
- **The page also shows each value that no opened page has**, because a model has to make up names and times.
- **Only a log that the active parser reads is shown.** That proves the outer form, and not that the source sends it.
- **The question holds no log that arrived here.** The model writes what it searches for, and that leaves the system. It gets the parser and one of our samples.
- **Official sites are a list of ours** in `log-types.json`, because a model would call any page official.
- **A rule from an example is made by code**, out of the texts that say what happens, and is shown only if it finds the example.
- **A test that comes from an example says where from**, also that it is a guess. Otherwise nobody knows that later.

## Rules that AI writes

- **AI answers with a rule in the Sigma format**, the same text that a person could write. So there is one way to read, try, change and
  save a rule, and a person can learn from it or repair it.
- **AI never saves a rule.** `RuleWriter` has no way to, and the page asks the person. A rule that finds nothing looks the same as a quiet
  day, so nobody would notice a wrong one later. This is stricter than for parsers, which can go live by themselves: a parser is checked
  against real logs, and a rule against what AI says it means.
- **Each rule comes with example logs**, at least one that gives a signal and one that does not. They go through the active parser
  and the detector's proved program. That finds wrong names of fields, conditions that are the wrong way round, and counts that are off by one.
- **The examples are made by the same model as the rule**, so both can share a mistake, such as the wrong name of an action. Therefore the model has to say
  what it is not sure of, and the page shows the examples and what the rule would have found in the last 24 hours.
- **A failed check goes back to the model**, with the last rule and the problem. After 4 questions the person gets the last rule and what is wrong with
  it. Each question can cost $1 at most.
- **The wish of the person stands beside the task, and everything else is data.** Events come from logs, which an attacker can write, and could ask
  the model to leave somebody out. The task forbids exceptions that the person did not ask for. That is no guarantee, so the person reads the rule.
- **The model sees at most 8 events of the last 24 hours**, each with other fields than the others. So only models that may receive log content
  can have this task, like for every other task but one.
- **A new rule never gets the ID of another**, because saving it would replace that one. A changed rule keeps its ID.
- **Only admins can ask**, because it costs money, and nobody at the spending limit.
- **No second model reviews a rule.** A person does, and the examples catch more of the usual mistakes. An evaluation with real models can show whether
  it would be worth its price.

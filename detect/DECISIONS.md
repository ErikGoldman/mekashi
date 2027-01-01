# Detection: decisions

- **The proved program `core/detector` decides, and Rust carries it out.** Rust answers its calls in
  `src/detect_services.rs`. `core/PROPERTIES.md` has what is proved.
- **A rule is data in one JSON form.** Starter rules are files in `rules/`, and those of people are in the database. A
  rule says what an event must have, with `all`, `any`, `not` and `fields`, and optionally how many other events must come
  before it in the same window. There is no code in a rule, so an AI can write one safely later.
- **A Sigma rule is translated when a person saves it.** The original text is kept beside it, so that it can be changed.
- **A Sigma rule is taken over as a whole or refused** with the reason. One that lost a part would look for something else
  without telling anybody. Regular expressions, address ranges, words anywhere in a log and the old way to count are refused. Of the
  correlations, only `event_count` with a lower limit is taken over, because our rules can say nothing else.
- **`sigma/` says where the fields of a log are in our events**, one file for each kind of log. A field that the parser does
  not know keeps its name under `unmapped`. If a starter parser changes, its file must change too, and a test compares them.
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
- **No rules of others come with this**, because the public collection has a licence of its own.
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

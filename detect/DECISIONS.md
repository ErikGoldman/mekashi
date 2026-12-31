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
- **Each batch reads the rules anew**, after the events of all its raw files and before any count or window. The proof needs
  this order. `src/look.rs` keeps it, and reads all raw files at once, and each window once for the whole batch.
- **Rules that count have a running count for each group and window** in the database, such as the failed logins of one address in
  one hour. Before, each batch read all events of its windows again, so ten times the logs meant a hundred times the reading, and a
  second detector only read the same. Now a detector reads only groups that can have a match, and any number of them can share the work.
- **A count can be too high, and never too low.** A message that comes twice counts twice, and then a group is read for nothing. A
  count that is always right would need a list of all events.
- **Once everybody knows of a match, its group is not read again** in that window. An attack that goes on gives one signal for each
  window. Before, a late log that was older than the match gave a second signal about the same thing.
- **After a rule is saved or switched on, the detector reads as before for a while**: until a window begins that no older event can be
  in. Nobody counted the older ones. This is at most a day, unless a source had logs from the future. `counted_after` in the
  database has the moment.
- **What the counts cost has a budget of its own**, `running_counts`. People hear of it at 5 and 10 dollars a day until they choose
  another amount. Whoever tries millions of made-up names makes a count for each, and nothing else would show that.
- **Counts stay for 10 days after their window**, and after 8 nobody relies on them. Logs come at most 7 days late.
- **One group is one record in the database, and that takes about 1,000 changes a second.** Each batch adds all its events of a group at
  once, so this is far away.
- **A group that has enough events is read whole.** If an address fails a million times and then logs in, the detector loads a
  million events once.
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
- **The detector looks at the table, not at the message.** The events of an attack can come in several raw files, and
  the message names only one. It reads the groups that the new events are in.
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
- **Silence is measured by arrival**, and not by the time in a log, because the clock of a machine can be wrong. The
  arrival comes from Ingest's count of the raw file that has the log.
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
- **The query leaves out events that no rule can use** (`event_filter.rs`). Otherwise one failed login makes the detector read
  every log line of that hour. The filter only says what surely cannot match: a missing field, a list, a wildcard, "not" and
  "exists" all let an event through, and the rules look at it again. A test compares both with the real query engine.
- **The new events of a batch are read with up to four queries side by side**, three raw files in each. One query after the other
  could not follow a busy source.
- **A machine is never up to date if even its newest log is old in every hour** in which it sends something. One current hour
  is enough to leave it alone, so a machine that was offline is not reported once it has caught up. V43 decides.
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

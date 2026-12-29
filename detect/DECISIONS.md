# Detection: decisions

- **The proved program `core/detector` decides, and Rust carries it out.** Rust answers its calls in
  `src/detect_services.rs`. `core/PROPERTIES.md` has what is proved.
- **A rule is data in one JSON form.** Starter rules are files in `rules/`, and those of people are in the database. A
  rule says what an event must have, with `all`, `any`, `not` and `fields`, and optionally how many other events must come
  before it in the same window. There is no code in a rule, so an AI can write one safely later.
- **A Sigma rule is translated when a person saves it.** The original text is kept beside it, so that it can be changed.
- **A Sigma rule is taken over as a whole or refused** with the reason. One that lost a part would look for something else
  without telling anybody. Regular expressions, address ranges, words anywhere in a log, counts and time frames are refused.
- **`sigma/` says where the fields of a log are in our events**, one file for each kind of log. A field that the parser does
  not know keeps its name under `unmapped`. If a starter parser changes, its file must change too, and a test compares them.
- **Each detector message reads the rules anew**, after the events of its raw file. The proof needs this order.
- **A changed rule gets the next version, and no rule can be deleted**, only switched off. Otherwise a version could mean two
  things, and the ID of a signal would too.
- **A rule with more than 100 matches in the last 24 hours is not saved.** Each match is a signal, and too many would hide the
  others. The number is a first guess.
- **No rules of others come with this**, because the public collection has a licence of its own.
- **A window starts at a multiple of its length.** So each detector puts an event into the same window, whenever it
  looks. An attack across the edge of two windows can stay below the limit in both.
- **The detector looks at the table, not at the message.** The events of an attack can come in several raw files, and
  the message names only one. It reads the windows that the new events are in.
- **The same match has the same signal ID.** It is made of the rule, its version, the window, the entities and the
  events that the signal names. So a repeated message repeats the signal, and later stages drop it.
- **A signal goes to its table before Scoring hears of it.** The other order can leave Scoring with a signal
  that nobody stored, if a late event changes the match between two tries.
- **Mandatory alerts go out first**, for all matches of the message.
- **A person lists who should send logs**, as an `ExpectedSender`: a machine, or any log of a source. The spec leaves
  open which inventory comes first. An import can write the same records later.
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

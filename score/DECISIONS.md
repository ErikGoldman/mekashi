# Scoring: decisions

- **The proved program `core/scorer` decides, and Rust carries it out.** Rust answers its calls in
  `src/score_services.rs`. `core/PROPERTIES.md` has what is proved.
- **A group is an entity in a window of event time.** Windows start at a multiple of their length, which is 24 hours
  unless the setting says otherwise. An attack across midnight gives two groups. They have one case if they
  share a signal.
- **A window is at most a year long.** The spec has no limit, and without one a typing error would put everything into one group.
- **A signal keeps its groups.** They are written down before anything is counted. If the user changes the window, a
  repeated message still counts in the old groups.
- **A group remembers only some of its signals**, by default the 250 most severe and the 250 newest ones. Before it
  forgets one, that signal is listed as a member. So a repeated message never counts twice.
- **A group changes only if nobody else changed it** since it was read. If somebody did, the program looks again.
- **A case has a number that starts with its time.** When two cases have a signal in common, the newer one is merged
  into the older one. The parent is written once and never changes.
- **`Investigation` hears of each change** of a case, with the ID of the oldest case. The
  request names the signals that the group remembers. `case_history` has all of them.
- **History is written before the change that it describes.** The other order could leave a merge without a trace. A
  repeated message repeats the row, and Storage drops it.
- **A model reviews weak groups**, with the proved program `core/group_reviewer`. The scorer leaves a request in the key-value
  store and writes "not reviewed" to `group_reviews`. The reviewer looks for requests every few seconds. There is one request for each
  group and not one for each signal, so a busy group costs one question in five minutes.
- **Only the scorer opens cases.** The reviewer sends an escalated group back to it through a queue. The same program then opens
  the case, connects the signals and tells Investigation.
- **The model sees rules, times, severities, counts and entities, and no logs.** It sees at most 50 signals, the most
  severe first. All of that is marked as untrusted, because an attacker chooses names. One question costs at most $1.
- **A paid question without an answer is not repeated** until the group changes. The group stays visible as not reviewed.
- **A common entity counts half**, such as the shared address of a gateway. A person marks it on the page.
- **A person's verdict closes a case, and new signals open it again.** The proved program `core/case_status` decides that. The
  verdict names how many changes the person saw. If the case has changed since, the verdict is kept and closes nothing.
- **Any of the four verdicts closes a case**, also "undetermined". The history has them all, and the case has the newest.
- **The status changes when Investigation takes the request**, and before the case goes on its list. With the other order an
  investigator could see the case still closed and drop the new signal.
- **A case lists at most 4,000 signals to recognize repeated ones.** After that, a repeated request can open it for no reason.

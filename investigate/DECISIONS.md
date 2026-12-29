# Investigation: decisions

- **The proved program `core/investigator` runs an investigation, and Rust carries it out** in
  `src/investigation_services.rs`. `core/PROPERTIES.md` has what is proved.
- **A report never claims something without evidence.** Each claim names results by number. The program refuses a report
  with a claim that names none, or one that was not saved. The model then hears why and tries again.
- **The evidence is saved before the report**: the query and its rows, under `reports/`. So a person can check a claim
  later, also when the raw logs are gone.
- **The program does not know whether a claim is true.** It knows only that somebody can check it.
- **It proposes and never acts.** The model can query tables and write a report. There is no call for anything else.
- **The first query is ours.** It gets the signals of the case, so the first question already has something to look at.
- **One case costs at most $5, over its whole life.** The money for a question or a query is set aside before it is
  spent. What is not spent goes back. If nobody knows whether it was spent, it counts as spent.
- **A question costs at most $1, a query at most $0.10, and an investigation has at most 12 questions.** The last question
  accepts only a report.
- **There is always a report.** If the money or the questions run out, it says that the investigation is unfinished, and
  people get an alert about it as about any other.
- **A case that changes is investigated again, at most once an hour.** The list of waiting cases remembers all signals
  that were asked about, up to 200.
- **A new case waits a moment first**, 10 seconds locally. An attack gives several signals within seconds.
- **A case that was merged into another one is not investigated.** Scoring asks about the other one.
- **A closed case is not investigated** until it gets a new signal, which opens it.
- **The model decides when to ask a stronger one**, which is the model assigned to `investigate_complex`. If there is
  none, the first one goes on.
- **What a query finds is marked as untrusted**, because an attacker writes logs. The model may still believe
  them. That is why it can do nothing but read and report.
- **Long results are cut** in the question, and the saved result has up to 1,000 rows. The gateway counts a token for
  each byte, so a long question would be refused as too expensive.
- **The case intake uses the program `core/alerter`**, with the status of the case and the list of cases as its
  channels, in that order. It needs the same promise: a message is finished only once everybody who must have it has confirmed that.

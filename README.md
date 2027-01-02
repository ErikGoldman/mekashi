# Mekashi

A serverless AI SIEM for AWS. It collects logs, finds what looks wrong, and lets an AI investigate it.

Built from the [build spec](https://claude.ai/artifact/Vhkz5VUCWAXbpCk2RN63mg). Each workstream owns
one top-level directory. `contracts/` is Workstream A, and every other workstream starts from
[contracts/README.md](contracts/README.md).

## Set up and check

You need rustup, uv, Node 24, and x86-64 Linux with AVX2, 16 GB of memory and Bazelisk under the name
`bazel`. The last are for the programs in `core/`, which are written and proved in Rattle.

```sh
make setup
make setup-core   # once. The Rattle compiler, about 1 GB
make -j check   # everything but the proofs
make chaos      # many more random crashes and errors between processes than in the check
make check-core   # proves and tests every program of the core
make planted-bugs # breaks each rule of the spec in a copy, and fails if no test notices
```

## Run the pipeline on your machine

```sh
make local      # then open http://127.0.0.1:4600
```

The terminal shows a link with which you create the first account. If you forget the password, stop the pipeline and run
`cargo run --release -p local-pipeline rescue NAME`.

The page sends sample logs and shows how they become raw files, then events, then rows in tables, and then signals,
cases and alerts.

- **Send logs:** **An attack** sends logs that the starter rules find. You can also send your own, as below. They stay
  on your machine.
- **Search:** you can look for an email address, IP address, host, file hash or any other type of value that you chose, in a
  range of time, or for a text. The page says how much it read, and on which days a value was seen.
- **Ingestion:** you choose which types of values can be searched for, and click the fields of recent logs that have them. You
  also say which times of logs can be right. Logs with other times wait for a repair or for you. A list shows the machines
  that are never up to date, how late they are, and the likely cause.
- **Trends:** a chart shows the counts over time.
- **Cases:** a pretend AI model can review the weak groups, investigate the cases and repair parsers, or a real one if
  you add a key. Its report links each claim to the query that shows it. You can close a case with a verdict, and new
  signals open it again.
- **Tables:** it shows how many files each table has. Small files are merged by themselves, or at once if you ask.
- **Sudden changes in volume:** it shows which source suddenly sent far fewer or far more logs than usual. You can make
  up a past for a source to see one at once.
- **Slow attacks:** it shows who did something small again and again for days or weeks.
- **Rules:** you can add your own in the Sigma format for AWS, Google Workspace and Linux, also ones that count events, try them on the last day, and switch any rule off.
  Each rule can have tests: parsed events that must give a signal and some that must give none, also for what has never happened.
  Beside the rule you see every type of log with its fields. AI can find an example log on the web, and the page says whether an official page confirms it or it is a guess.
  You can also say in your own words what you want to find. AI writes the rule with example logs, the real parser and detector check them, and
  you decide whether to save it.
- **Parsers:** you can change how a source is read, go back to an older version, and read old logs again. If logs cannot
  be read, it says why, and an AI model can repair the parser. A second one reviews the repair, and you choose how sure it must be before a parser
  goes live without you.
- **Raw files:** the list says which of them are still needed, and deletes the others after a number of days if you ask
  for that. You can give up a log that no parser can read, so that it does not keep its file.
- **Settings:** you can set budgets and a spending limit, add channels that receive the alerts, and say who should send logs.
- **Accounts:** an analyst looks at everything, searches and gives verdicts. An admin also changes settings, rules, parsers and
  accounts. You can let others in with a password, or with Google, Microsoft, Okta, Auth0 or any other provider that speaks
  OpenID Connect. Register the SIEM there as a web application, and enter its issuer, client ID and client secret. The page
  then shows the return address that the provider asks for.
  - *Who may come in, and as what:* you name addresses, whole domains, or groups of the provider. For groups, let the provider
    add them to the ID token, and enter the name of that field. Microsoft sends the ID of a group in place of its name. Google
    sends no groups.
  - *If you remove somebody at the provider,* they are out here within an hour. If the provider can use SCIM, turn it on here and
    give it the address and the token that the page shows. Then it counts at once. That needs an address that the provider can
    reach, so it cannot work on your own machine.
  - *Accounts with a password* are not at the provider. Disable those on the page.

The data is in `.local-data/`. Delete that folder to start over, or to use a starter parser that you changed. A newer
version can refuse the folder of an older one, and says so when it starts.

You can send logs of your own. Those that are more than 7 days old wait on the page, unless you raise the limit for their source.

```sh
curl http://127.0.0.1:4600/v1/logs/syslog -H 'Authorization: Bearer local-only' --data-binary @my.log
```

## Where code goes

The root workspaces find packages by path, so adding one needs no change outside your directory:

| Language | Path |
| --- | --- |
| Rust | `<workstream>/crates/<name>/` |
| Python | `<workstream>/python/<name>/` |
| TypeScript | `<workstream>/ts/<name>/` |

A cloud SDK is allowed only in `adapters/`, `budget/adapters/`, `storage/adapters/`, and the two
folders for AWS in `deploy/`. CI fails if it appears anywhere else.

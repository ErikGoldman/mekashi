# Serverless AI SIEM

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

The page sends sample logs and shows how they become raw files, then events, then rows in tables, and then signals,
cases and alerts.

- **Send logs:** **An attack** sends logs that the starter rules find. You can also send your own, as below. They stay
  on your machine.
- **Search:** you can look for a text, or for everything about one address, host or user. The page says how much it read.
- **Trends:** a chart shows the counts over time.
- **Cases:** a pretend AI model can review the weak groups, investigate the cases and repair parsers, or a real one if
  you add a key. Its report links each claim to the query that shows it. You can close a case with a verdict, and new
  signals open it again.
- **Tables:** it shows how many files each table has. Small files are merged by themselves, or at once if you ask.
- **Sudden changes in volume:** it shows which source suddenly sent far fewer or far more logs than usual. You can make
  up a past for a source to see one at once.
- **Slow attacks:** it shows who did something small again and again for weeks.
- **Rules:** you can add your own in the Sigma format, try them on the last day, and switch any rule off.
- **Parsers:** you can change how a source is read, go back to an older version, and read old logs again. If logs cannot
  be read, it says why, and an AI model can repair the parser.
- **Raw files:** the list says which of them are still needed, and deletes the others after a number of days if you ask
  for that. You can give up a log that no parser can read, so that it does not keep its file.
- **Settings:** you can set budgets, add channels that receive the alerts, and say who should send logs.

The data is in `.local-data/`. Delete that folder to start over, or to use a starter parser that you changed. A newer
version can refuse the folder of an older one, and says so when it starts.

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

A cloud SDK is allowed only in `adapters/`, `budget/adapters/` and `storage/adapters/`. CI fails if
it appears anywhere else.

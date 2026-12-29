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
```

## Run the pipeline on your machine

```sh
make local      # then open http://127.0.0.1:4600
```

The page sends sample logs and shows how they become raw files, then events, and then rows in tables
that you can search. A chart shows the counts over time. The data is in
`.local-data/`. Delete that folder to start over, or to use a starter parser that you changed. You can also send your own logs, which stay on your machine:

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

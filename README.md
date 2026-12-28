# Serverless AI SIEM

Built from the [build spec](https://claude.ai/artifact/Vhkz5VUCWAXbpCk2RN63mg). Each workstream owns
one top-level directory. `contracts/` is Workstream A, and every other workstream starts from
[contracts/README.md](contracts/README.md).

## Set up and check

You need rustup, uv and Node 24.

```sh
make setup
make -j check   # everything CI runs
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

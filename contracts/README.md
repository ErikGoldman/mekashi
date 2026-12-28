# Contracts, version 1

What every other workstream builds on. Only Workstream A edits this directory.

| Path | Contents |
| --- | --- |
| `schemas/v1/` | The records, settings and tables, as JSON Schema. The only place they are defined |
| `crates/siem-contracts` | Rust: generated types, portable interfaces, ID functions and in-memory fakes |
| `python/siem-contracts`, `ts/siem-contracts` | Generated types and validation only. [DECISIONS.md](DECISIONS.md) explains the split |
| `suite/` | Behavior scenarios that the fakes pass and the real adapters must pass |
| `fixtures/golden/` | CloudTrail, Google Workspace and syslog: raw input, envelopes, events and signals. All synthetic |
| `fixtures/records/` | Valid and invalid samples of every record |
| `*/sample-service` | An example in each language: a Rust stage, a Python worker and browser code |

## Use it

In Rust, use the fakes through the `testing` feature:

```toml
[dependencies]
siem-contracts = { path = "../../../contracts/crates/siem-contracts" }

[dev-dependencies]
siem-contracts = { path = "../../../contracts/crates/siem-contracts", features = ["testing"] }
```

In Python, import from `siem_contracts.generated`. In TypeScript, import from `@siem/contracts`.

Read JSON with `serde_json::from_str`, `Record.from_json` or `parseRecord`. Each one checks the
schema. In Python, write with `to_json`.

## Rules the types cannot show

- An optional field is left out when it has no value. It is never null.
- Readers ignore unknown fields, so a new optional field breaks nobody.
- Create `event_id` and `signal_id` with the functions in the Rust crate, never by hand.
- Every fake has `faults`. Use `after` to test a write that landed although the caller saw an error.
- A budget never stops work. Recording a cost can fail, and the paid result must survive that.

## Fixtures

`golden/rules.json` states each golden rule in words, for Detection to implement.
`golden/group_fields.json` holds the group fields behind the expected entities. Windows are fixed
blocks that start at multiples of `window_seconds` since 1970. Entity values are lowercase.

## Change a contract

Send Workstream A the reason, the affected consumers and a new fixture. To make the change:

1. Edit `schemas/v1/`, and add or change samples in `fixtures/records/`.
2. Run `make generate`.
3. Run `make -j check`.

A breaking change gets a new version, and both run until every consumer has moved.

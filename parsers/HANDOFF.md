# Handoff: Parsers

## What works

- The parse worker, on the portable interfaces. The proved program `core/parse_worker` runs it, and Rust
  carries out its calls in `parse_services.rs`.
- Starter parsers for CloudTrail, Google Workspace and syslog. They reproduce the golden events exactly.
- Tests inject errors before and after each read and write, and deliver messages twice. The output
  stays the same.
- `local/` runs it as a real program and kills it again and again. Every accepted record still becomes
  events or a failure.
- On a developer machine, 16 MiB of syslog (180,000 lines) takes about 3 seconds.

## Known limits

- **A program can use up the memory of its process**, for example by doubling a text in a loop. The
  functions that let a log do this are left out, so only the author of a program can. Programs that AI
  writes must run in a process of their own with a memory limit.
- **The time limit is checked between steps**, so one long function call can go past it.
- **A local parser is installed once.** Changing a starter file has no effect on existing local data.

## What does not exist yet

| Missing | Waits for |
| --- | --- |
| Repair of failed parsers by AI, and the sandbox for it | The model gateway (E) |
| Promotion, rollback and replay | V5 from the core (D), and Storage (H) |
| Records marked as parsed | A way to find the raw object of a `BatchCommitted`. See the gaps in `contracts/HANDOFF.md` |
| A program to deploy | The cloud adapters (B) |

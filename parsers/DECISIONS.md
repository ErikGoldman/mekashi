# Parsers: decisions

- **Every record becomes events or a failure.** A program that returns no events has failed, because
  otherwise a log could vanish without anyone noticing.
- **A source without a parser, or with one that does not compile, gets failures** instead of retries.
  Its raw data stays, and a later parser can read it. Its `parser_id` is then `none`.
- **A damaged setting stops the parsing of its source.** Events with missing entities would look
  complete, and nobody would notice that signals no longer group.
- **A new parser is used for the next raw object.** The worker reads `ActiveParser` each time and keeps
  only the compiled program.
- **The fingerprint of a failure ignores numbers from the log**, so 1,000 records that break in the same
  way are one problem to repair. The place in the program is part of it.
- **Failures are staged before the batch is announced**, so that Storage never sees a batch whose
  failures are missing.
- **The proved program `core/parse_worker` runs the worker.** It hands on nothing unless every record is
  accounted for. It takes one batch at a time, and there is no second version in Rust.
- **A parser does not mark a record as parsed.** That needs committed events, and only Storage knows
  about them.
- **Starter parsers keep fields that they do not know** in `unmapped`. They refuse a body that has one
  bad line, because a record is parsed completely or not at all.
- **An old syslog line without a year gets it from the time of arrival**, so that a replay next year
  gives the same time.

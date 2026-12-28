/** Every sample record passes validation unchanged, and every invalid one is rejected. */
import assert from "node:assert/strict";
import { globSync, readFileSync } from "node:fs";
import { basename } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { type ContractRecords, parseRecord } from "../src/index.ts";

type RecordName = keyof ContractRecords;

interface Samples {
  valid: unknown[];
  invalid: { why: string; value: unknown }[];
}

const FIXTURES = fileURLToPath(new URL("../../../fixtures/", import.meta.url));

function read<T>(path: string): T {
  return JSON.parse(readFileSync(path, "utf8")) as T;
}

for (const path of globSync(`${FIXTURES}records/*.json`)) {
  const name = basename(path, ".json") as RecordName;
  const { valid, invalid } = read<Samples>(path);
  test(`${name} samples round-trip`, () => {
    for (const value of valid) {
      assert.deepEqual(parseRecord(name, JSON.stringify(value)), value);
    }
  });
  for (const { why, value } of invalid) {
    test(`${name} rejects: ${why}`, () => {
      assert.throws(() => parseRecord(name, JSON.stringify(value)), TypeError);
    });
  }
}

const goldenRecords: [string, RecordName][] = [
  ["envelopes.json", "Envelope"],
  ["events.json", "Event"],
  ["signals.json", "Signal"],
  ["signal_entities.json", "SignalEntity"],
];

for (const [fileName, name] of goldenRecords) {
  test(`golden ${fileName} round-trips`, () => {
    const paths = globSync(`${FIXTURES}golden/*/${fileName}`);
    assert.equal(paths.length, 3);
    for (const value of paths.flatMap((path) => read<unknown[]>(path))) {
      assert.deepEqual(parseRecord(name, JSON.stringify(value)), value);
    }
  });
}

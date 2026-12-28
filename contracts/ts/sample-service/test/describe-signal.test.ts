import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { describeSignal } from "../src/index.ts";

const signalsFile = new URL("../../../fixtures/golden/syslog/signals.json", import.meta.url);

test("a golden signal is described", () => {
  const [signal] = JSON.parse(readFileSync(signalsFile, "utf8"));
  assert.equal(
    describeSignal(JSON.stringify(signal)),
    "high: ssh_login_after_failures (hostname web-1.example.com, ip 203.0.113.200, user deploy)",
  );
});

test("a malformed signal is rejected", () => {
  assert.throws(() => describeSignal("{}"), TypeError);
});

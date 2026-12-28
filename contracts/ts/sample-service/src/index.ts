/** An example of browser code built on the contracts. It describes a signal from the API. */
import { parseRecord } from "@siem/contracts";

export function describeSignal(json: string): string {
  const signal = parseRecord("Signal", json);
  const entities = signal.entities.map(({ type, value }) => `${type} ${value}`).join(", ");
  return `${signal.severity}: ${signal.rule_id} (${entities})`;
}

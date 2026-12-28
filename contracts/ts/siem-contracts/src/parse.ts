import { Ajv2020, type ValidateFunction } from "ajv/dist/2020.js";

import bundle from "../../../generated/contracts.schema.json" with { type: "json" };
import type * as contracts from "./generated.ts";

/** Records that cross a trust or stage boundary, by schema name. */
export interface ContractRecords {
  Alert: contracts.Alert;
  AlertChannel: contracts.AlertChannel;
  BatchCommitted: contracts.BatchCommitted;
  BudgetSetting: contracts.BudgetSetting;
  CaseHistory: contracts.CaseHistory;
  CaseRequest: contracts.CaseRequest;
  CostLogEntry: contracts.CostLogEntry;
  Envelope: contracts.Envelope;
  EnvelopeHeader: contracts.EnvelopeHeader;
  Event: contracts.Event;
  GroupFieldsSetting: contracts.GroupFieldsSetting;
  GroupReview: contracts.GroupReview;
  GroupingSetting: contracts.GroupingSetting;
  ParseFailure: contracts.ParseFailure;
  ParsedBatch: contracts.ParsedBatch;
  RawObjectRef: contracts.RawObjectRef;
  RawTtlSetting: contracts.RawTtlSetting;
  RegisteredModel: contracts.RegisteredModel;
  Report: contracts.Report;
  SettingChange: contracts.SettingChange;
  Signal: contracts.Signal;
  SignalEntity: contracts.SignalEntity;
  RawObjectStatus: contracts.RawObjectStatus;
  ActiveParser: contracts.ActiveParser;
  Source: contracts.Source;
  StageStat: contracts.StageStat;
  StagedFile: contracts.StagedFile;
  TaskAssignment: contracts.TaskAssignment;
  Verdict: contracts.Verdict;
}

const BUNDLE_ID = "contracts";
const ajv = new Ajv2020({ strict: false });
ajv.addSchema(bundle, BUNDLE_ID);

/** Parses JSON text and checks it against the schema. Throws TypeError if it does not match. */
export function parseRecord<Name extends keyof ContractRecords>(
  name: Name,
  json: string,
): ContractRecords[Name] {
  const validate = ajv.getSchema(`${BUNDLE_ID}#/$defs/${name}`) as ValidateFunction<
    ContractRecords[Name]
  >;
  const value: unknown = JSON.parse(json);
  if (!validate(value)) {
    throw new TypeError(`invalid ${name}: ${ajv.errorsText(validate.errors)}`);
  }
  return value;
}

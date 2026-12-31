// What people set about the logs of each source: what can be searched for, which times can be right, and what groups
// signals. It also shows whose times are wrong.

const COMPARISONS = {
  ignore_case: "upper and lower case are the same",
  exact: "exactly as written",
  ip: "as an IP address",
};
const UNLIKELY = {
  fail: "wait for a repair of the parser or a person",
  use_arrival: "are stored with the time of arrival",
};
const LATE = {
  same_gap: "always by the same time",
  falls_behind: "more and more",
  varies: "sometimes more, sometimes less",
};
const EVERY_SOURCE = "every other source";

const scopeOf = (sourceId) => sourceId ? { kind: "source", source_id: sourceId } : { kind: "global" };
const settingOf = (all, sourceId) => all.find(({ scope }) => (scope.source_id ?? "") === sourceId);
const values = (form) => Object.fromEntries(new FormData(form));

function duration(milliseconds) {
  const minutes = Math.round(milliseconds / 60_000);
  if (minutes < 120) return `${minutes} min`;
  if (minutes < 48 * 60) return `${(minutes / 60).toFixed(1)} h`;
  return `${(minutes / 1440).toFixed(1)} days`;
}

/** Fills the section, and returns a function that shows everything anew. The tools are those of the page. */
export function ingestion({ byId, element, showTable, api, sendJson, guarded, plural }) {
  let known = {};

  // Each change is shown at once.
  const change = (path, body) => guarded(async () => {
    await sendJson(path, body);
    await show();
  });

  function button(text, key, onclick) {
    const made = element("button", { className: "link", type: "button", onclick }, text);
    made.dataset.key = `ingestion/${key}`;
    return made;
  }

  const typeNames = () => known.index_types.map(({ name }) => name);

  function saveTypes(indexTypes) {
    return change("/api/index-types", { schema_version: 1, index_types: indexTypes });
  }

  function saveFields(sourceId, indexFields) {
    return change("/api/index-fields", { schema_version: 1, scope: scopeOf(sourceId), index_fields: indexFields });
  }

  const fieldsOf = (sourceId) => settingOf(known.index_fields, sourceId)?.index_fields ?? [];

  function showTypes() {
    showTable("index-types", ["Type", "Two values are the same", ""], known.index_types.map((type, index) => ({
      cells: [
        type.name, COMPARISONS[type.comparison],
        button("Remove", `type/${type.name}`, () => saveTypes(known.index_types.toSpliced(index, 1))),
      ],
    })), "There is no type yet, so no value can be found quickly.");
    const names = byId("event-search-type");
    const chosen = names.value;
    names.replaceChildren(element("option", { value: "" }, "any type"), ...typeNames().map((name) => element("option", {}, name)));
    names.value = chosen;
  }

  function showFields() {
    showTable("index-fields", ["Source", "Field", "Type", ""], known.index_fields.flatMap(({ scope, index_fields }) =>
      index_fields.map(({ field, index_type }, index) => ({
        cells: [
          scope.source_id ?? "every source", element("code", {}, field), index_type,
          button("Remove", `field/${scope.source_id ?? ""}/${field}/${index_type}`,
            () => saveFields(scope.source_id ?? "", index_fields.toSpliced(index, 1))),
        ],
      }))), "No field is chosen, so nothing can be found by a value.");
  }

  /** Lets a person choose a field by the values that recent logs have in it. */
  async function pickFields(sourceId) {
    const found = await api(`/api/index-fields/found/${encodeURIComponent(sourceId)}`);
    showTable("found-fields", ["Field", "In recent logs", "Is a", ""], found.map(({ field, examples }) => {
      const already = [...fieldsOf(""), ...fieldsOf(sourceId)].filter((it) => it.field === field).map((it) => it.index_type);
      const type = element("select", { ariaLabel: `Type of ${field}` },
        ...typeNames().map((name) => element("option", { selected: name === already[0] }, name)));
      return {
        cells: [
          element("code", {}, field), element("span", { className: "wrapped" }, examples.join(", ")),
          element("span", {}, type, already.length > 0 ? ` already ${already.join(", ")}` : ""),
          element("span", { className: "bar" },
            button("Try", `try/${field}`, () => preview(sourceId, { field, index_type: type.value })),
            button("Use in this source", `use/${field}`, () => addField(sourceId, sourceId, { field, index_type: type.value })),
            button("In every source", `everywhere/${field}`, () => addField(sourceId, "", { field, index_type: type.value }))),
        ],
      };
    }), "This source has no stored events yet. Send some logs first.");
  }

  const preview = (sourceId, field) => guarded(async () => {
    const { events, values: found } = await sendJson("/api/index-fields/preview", { source_id: sourceId, index_fields: [field] });
    const shown = found.slice(0, 20).map(({ value }) => value).join(", ");
    byId("index-preview").textContent = found.length === 0
      ? `None of the last ${plural(events, "event")} has a value there that can be ${field.index_type}.`
      : `The last ${plural(events, "event")} would be found by: ${shown}${found.length > 20 ? ", …" : ""}`;
  });

  async function addField(shownSource, sourceId, added) {
    const is_same = ({ field, index_type }) => field === added.field && index_type === added.index_type;
    await saveFields(sourceId, [...fieldsOf(sourceId).filter((it) => !is_same(it)), added]);
    await guarded(() => pickFields(shownSource));
  }

  function showGroupFields() {
    showTable("group-fields", ["Source", "Field", "Type", ""], known.group_fields.flatMap((setting) => {
      const source = setting.scope.source_id;
      const fields = setting.group_fields.map(({ field, entity_type }, index) => ({
        cells: [
          source ?? EVERY_SOURCE, element("code", {}, field), entity_type,
          button("Remove", `group/${source ?? ""}/${field}/${entity_type}`,
            () => change("/api/group-fields", { ...setting, group_fields: setting.group_fields.toSpliced(index, 1) })),
        ],
      }));
      if (!source) return fields;
      const reset = button("Follow every other source", `group/${source}`, () => change("/api/group-fields/reset", source));
      return [...fields, { cells: [source, element("span", { className: "quiet" }, "nothing else"), "", reset] }];
    }), "No field is chosen, so signals are never grouped.");
  }

  function showTimes() {
    const all = settingOf(known.event_times, "") ? known.event_times : [known.default_event_times, ...known.event_times];
    showTable("event-times", ["Source", "Oldest", "Ahead of us", "All others", "Up to date", ""], all.map((setting) => {
      const source = setting.scope.source_id;
      return {
        cells: [
          source ?? EVERY_SOURCE, plural(setting.max_hours_late, "hour"), plural(setting.max_minutes_ahead, "minute"),
          UNLIKELY[setting.otherwise], `within ${plural(setting.current_within_minutes, "minute")}`,
          source ? button("Remove", `times/${source}`, () => change("/api/event-times/reset", source)) : "",
        ],
      };
    }), "");
  }

  function showLate() {
    const rows = known.late_senders.map(({ source_id, sender, likely_cause }) => ({
      cells: [
        source_id, sender.machine ?? "the whole source", LATE[sender.kind],
        sender.least_gap_ms === sender.most_gap_ms
          ? duration(sender.least_gap_ms) : `${duration(sender.least_gap_ms)} to ${duration(sender.most_gap_ms)}`,
        element("span", { className: "wrapped" }, likely_cause),
      ],
    }));
    showTable("late-senders", ["Source", "Machine", "Late", "Even its newest logs", "Likely cause"], rows,
      "Every machine is up to date, or sends too little to tell.");
    byId("late-more").textContent = known.late_senders_not_listed > 0 ? `and ${known.late_senders_not_listed} more` : "";
  }

  async function showUnlikely() {
    const unlikely = await api("/api/event-times/unlikely");
    showTable("unlikely-times", ["Source", "Machine", "Logs", "What is wrong with one of them", ""], unlikely.map(([source, machine, logs, example]) => ({
      cells: [
        source, machine || "unknown", String(logs), element("span", { className: "wrapped" }, example),
        button("Store with the time of arrival", `arrival/${source}/${machine}`, () => useArrival(source)),
      ],
    })), "No log waits because of its time.");
  }

  function useArrival(sourceId) {
    const current = settingOf(known.event_times, sourceId) ?? settingOf(known.event_times, "") ?? known.default_event_times;
    return change("/api/event-times", { ...current, scope: scopeOf(sourceId), otherwise: "use_arrival" });
  }

  async function show() {
    known = await api("/api/ingestion");
    showTypes();
    showFields();
    showGroupFields();
    showTimes();
    showLate();
    await showUnlikely();
  }

  byId("index-type").onsubmit = async (submitted) => {
    submitted.preventDefault();
    await saveTypes([...known.index_types, values(submitted.target)]);
    submitted.target.reset();
  };
  byId("pick-fields").onsubmit = async (submitted) => {
    submitted.preventDefault();
    byId("index-preview").textContent = "";
    await guarded(() => pickFields(submitted.target.source_id.value));
  };
  byId("group-field").onsubmit = async (submitted) => {
    submitted.preventDefault();
    const { source_id, ...added } = values(submitted.target);
    const current = settingOf(known.group_fields, source_id) ?? settingOf(known.group_fields, "");
    await change("/api/group-fields", {
      schema_version: 1, scope: scopeOf(source_id), group_fields: [...(current?.group_fields ?? []), added],
    });
  };
  byId("event-time").onsubmit = async (submitted) => {
    submitted.preventDefault();
    const { source_id, otherwise, ...limits } = values(submitted.target);
    const numbers = Object.fromEntries(Object.entries(limits).map(([name, value]) => [name, Number(value)]));
    await change("/api/event-times", { schema_version: 1, scope: scopeOf(source_id), otherwise, ...numbers });
  };
  byId("check-lateness").onclick = () => guarded(async () => {
    await sendJson("/api/late-senders/check", null);
    await show();
  });
  for (const [select, names] of [["index-type", COMPARISONS], ["event-time", UNLIKELY]]) {
    const field = byId(select)[select === "index-type" ? "comparison" : "otherwise"];
    field.append(...Object.entries(names).map(([value, text]) => element("option", { value }, text)));
  }
  return show;
}

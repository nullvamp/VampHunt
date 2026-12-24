import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { displayValue, heading, organize, profiles, structured } from "../src/recordFields.ts";

test("every source table has an ordered layout or a dedicated MFT view", () => {
  const source = readFileSync(new URL("../src-tauri/src/investigation.rs", import.meta.url), "utf8");
  const body = source.split("fn allowed_source_table(")[1].split("\n}")[0];
  const tables = [...body.matchAll(/"(\w+)"/g)].map(m => m[1]);
  const mft = ["mft_records", "mft_file_names", "mft_data_attributes"];
  assert.deepEqual(tables.sort(), [...Object.keys(profiles), ...mft].sort());
  for (const [table, [title, keys]] of Object.entries(profiles)) {
    const first = keys.split(" ")[0];
    const { items } = organize(table, { source_path: "sample", extra_field: 0, [first]: "item" });
    assert.ok(title && first);
    assert.equal(items[0].group, "identity", table);
    assert.equal(items[0].key, first, table);
    assert.equal(items.find(i=>i.key === "extra_field").value, 0);
    assert.equal(items.at(-1).group, "origin");
  }
});

test("a Windows activity name depends on both the event ID and provider", () => {
  const ev = { EventID: "3", Provider: "Microsoft-Windows-Sysmon", Level: 4, Computer: "lab",
    EventData: '{"SourceIp":"192.0.2.1","DestinationIp":"203.0.113.1","Initiated":"false","Protocol":"tcp","ProcessId":42}' };
  assert.equal(heading("evtx_events", ev), "Network connection");
  assert.equal(heading("evtx_events", { ...ev, Provider: "Example" }), "Windows event 3");
  const rows = organize("evtx_events", ev).items;
  assert.equal(rows.find(r=>r.key === "Level").value, "Information (4)");
  assert.equal(rows.find(r=>r.key === "Initiated").value, "No");
  assert.equal(rows.find(r=>r.key === "Protocol").value, "TCP");
  assert.equal(rows.find(r=>r.key === "SourceIp").group, "connection");
  assert.equal(rows.find(r=>r.key === "ProcessId").group, "process");
  assert.equal(rows.find(r=>r.key === "DestinationIp").label, "Destination IP");
});

test("decoded evidence preserves large integers, fractions, zero and quoted strings", () => {
  const text = '{"raw":18446744073709551615,"text":"number 99999999999999999","seconds":0.0000010,"items":[1,0,false]}';
  assert.deepEqual(structured(text), {
    raw: "18446744073709551615", text: "number 99999999999999999", seconds: "0.0000010", items: [1, 0, false]
  });
  const invalid = '{"oops":';
  assert.equal(structured(invalid), invalid);
  const fields = { EventData: invalid, RawJSON: "{}", UserID: null, Computer: "" };
  assert.deepEqual(organize("evtx_events", fields).items.map(r=>r.value), [invalid]);
  assert.equal(fields.RawJSON, "{}");
  assert.equal(typeof displayValue("registry_history","artifact","__proto__",{}), "string");
});

test("shortcut, Jump List, NTFS and UserAssist dates describe their actual source", () => {
  const label = (table, fields) => organize(table, fields).items.find(i=>i.group === "times").label;
  assert.equal(label("LNK_Files", { Time_Access:"stamp" }), "Target accessed");
  assert.equal(label("Automatic_JumpLists", { Time_Access:"stamp" }), "Destination last modified");
  assert.equal(label("registry_activity", { artifact:"userassist", observed_utc:"stamp" }), "Last recorded run");
  const row = organize("ntfs_log_records", { undo_times:'{"created":"stamp"}' }).items[0];
  assert.equal(row.group, "times");
  assert.equal(row.value.created, "stamp");
});

test("platform-specific fields keep their context and registry values remain readable", () => {
  const label = (table, fields, key) => organize(table, fields).items.find(i=>i.key === key).label;
  assert.equal(label("macos_files", {original_path:"/old"}, "original_path"), "Put Back destination");
  assert.equal(label("linux_sockets", {src_port:0}, "src_port"), "Local port");
  assert.equal(label("linux_container_logs", {kind:"docker_local_log",line:2}, "line"), "Frame number");
  assert.deepEqual(displayValue("registry_values", "ValueData", 'MultiString(["one","two"])', {}), ["one","two"]);
  assert.equal(displayValue("registry_values", "ValueData", 'String("C:\\\\Logs")', {}), "C:\\Logs");
  assert.equal(displayValue("browser_downloads","opened",0,{}), "No");
});

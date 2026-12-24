import assert from "node:assert/strict";
import { test } from "node:test";
import {
  commandHint,
  defaultLanguage,
  findingText,
  scriptLanguage,
  searchRows,
  sourceLabel,
  templates,
  validRun,
} from "../src/labModel.ts";

const saved = {
  started: "2026-01-01T12:34:56.7654321Z",
  source: "E:\\Evidence\\Disk.E01",
  volume: 0,
  volume_folder: "Volume-03-APFS-02",
  language: "bash",
  code: 'find "$Evidence" -type f',
  elapsed: 20,
  matched: 3000,
  more: true,
  skipped: 2,
  sha256: "a".repeat(64),
};

test("host language is independent of the evidence OS", () => {
  assert.equal(defaultLanguage("Win32"), "powershell");
  assert.equal(defaultLanguage("Linux x86_64"), "bash");
  assert.equal(defaultLanguage("MacIntel"), "zsh");
  assert.equal(templates("zsh", "macOS")[0].os, "macOS");
  assert.equal(templates("powershell", "Linux")[0].os, "Linux");
  assert.equal(templates("bash", "Windows")[0].os, "Windows");
  assert.equal(templates("bash", "macOS")[0].os, "macOS");
  assert.equal(templates("bash")[0].title, "List files");
});

test("recognize only the supported script extensions", () => {
  assert.equal(scriptLanguage("C:\\report.ps1\\My script.SH"), "bash");
  assert.equal(scriptLanguage("image.ps1"), "powershell");
  assert.equal(scriptLanguage("script.ZSH"), "zsh");
  assert.equal(scriptLanguage("example.py"), "python");
  assert.equal(templates("python", "Windows")[0].os, "Windows");
  assert.equal(scriptLanguage("query.SQL"), "sql");
  assert.equal(scriptLanguage("script.ps1.txt"), undefined);
  assert.equal(scriptLanguage("script.cmd"), undefined);
});

test("advisories name the selected shell and offline replacement without executing the draft", () => {
  assert.match(commandHint("zsh", '# header\nmdfind "query" | wc -l'), /Zsh.*Line 2.*mdfind.*find/);
  assert.match(commandHint("powershell", "GET-WINEVENT -Path file"), /PowerShell.*Read-VHEvtx/);
  assert.match(commandHint("bash", "journalctl --file=test"), /Bash.*vh events/);
  assert.equal(commandHint("bash", "mdfind() { echo ok; }\nmdfind test"), undefined);
  assert.equal(commandHint("zsh", 'print "plutil"'), undefined);
  assert.equal(commandHint("python", 'print("mdfind")'), undefined);
  assert.equal(commandHint("sql", "SELECT * FROM events"), undefined);
});

test("filter the preview without changing the original data or order", () => {
  const rows = [
    ["a", "Login"],
    ["b", "403"],
    ["c", "Login failed"],
  ];
  assert.deepEqual(searchRows(rows, " LOGIN "), [rows[0], rows[2]]);
  assert.deepEqual(searchRows(rows, "user"), []);
  assert.equal(searchRows(rows, ""), rows);
  assert.equal(rows.length, 3);
});

test("finding notes preserve full values, source, timestamp and incomplete results", () => {
  const raw = "x".repeat(600);
  const text = findingText(saved, ["LineNumber", "Line"], ["3", raw]);
  for (const expected of [
    saved.source,
    "Volume-03-APFS-02",
    saved.started,
    saved.sha256,
    "Partial search",
    "preview limited",
    raw,
  ]) {
    assert.ok(text.includes(expected));
  }
  assert.equal(sourceLabel({ ...saved, volume: null }), saved.source);
  assert.equal(sourceLabel({ ...saved, language: "sql" }), "Parsed events");
});

test("history rejects malformed entries and accepts stopped runs", () => {
  assert.equal(validRun(saved), true);
  assert.equal(validRun({ ...saved, error: "Stopped by analyst.", matched: null, skipped: null }), true);
  for (const bad of [
    null,
    {},
    { language: "__proto__" },
    { volume: -1 },
    { matched: null },
    { skipped: {} },
    { code: 0 },
  ]) {
    assert.equal(validRun(bad && Object.keys(bad).length ? { ...saved, ...bad } : bad), false);
  }
});

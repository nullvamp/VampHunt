import assert from "node:assert/strict";
import { test } from "node:test";
import { matchingArtifacts, parserInputs } from "../src/artifacts.ts";

test("journals stay separate and audit rotations share a job only within one directory", () => {
  const files = [
    { parser: "linux-journal", path: "journal/a/system.journal" },
    { parser: "linux-journal", path: "journal/b/system.journal" },
    { parser: "linux-journal", path: "journal/b/system.journal~" },
    { parser: "linux-audit", path: "audit/audit.log" },
    { parser: "linux-audit", path: "audit/audit.log.1.gz" },
    { parser: "linux-audit", path: "other\\audit\\audit.log.1" },
    { parser: "linux-audit", path: "other\\audit\\audit.log" },
  ];
  assert.deepEqual(parserInputs([...files, files[0]], "collection"), [...files.slice(0,4), files[5]]);
});

test("folder jobs cover standard names and keep renamed files as individual inputs", () => {
  const items = [
    ["evtx", "A/System.evtx"], ["evtx", "B/System.EVTX"], ["evtx", "C/log.bin"],
    ["scheduled-tasks", "Morning"], ["scheduled-tasks", "Evening"],
    ["browser-history", "User1/History"], ["browser-history", "User2/History"],
    ["prefetch", "APP.PF"], ["prefetch", "prefetch.bin"], ["lnk", "link.bin"],
  ].map(([parser, path]) => ({ parser, path }));
  assert.deepEqual(parserInputs(items, "collection").map(i => i.path), [
    "collection", "C/log.bin", "collection", "User1/History", "User2/History",
    "collection", "prefetch.bin", "link.bin",
  ]);
});

test("evidence search includes later results by either type or path", () => {
  const items = Array.from({length: 800}, (_, n) => ({kind: "LNK", path: n + ".lnk"}));
  const end = {kind:"Browser history", path:"Users/Mira/History"};
  items.push(end);
  assert.deepEqual(matchingArtifacts(items, "  browser "), [end]);
  assert.deepEqual(matchingArtifacts(items, "mira"), [end]);
  assert.equal(matchingArtifacts(items, "").length, 801);
});

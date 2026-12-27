import test from "node:test";
import assert from "node:assert/strict";
import { bestVolume, mapRoot, preferredShell, promptFor, consoleText, pathRequest } from "../src/labPaths.ts";
import { sourceLabel, commandHint } from "../src/labModel.ts";

const root = (path, drive, score = 10) => ({ path, drive, system: "Windows", score });
const c = root("Host/C", "C"),
  d = root("Host/D", "D", 1);
const windows = mapRoot([c, d], c, "");
const bash = mapRoot([], undefined, "", "Linux");

test("pick a system partition before a boot or data volume, skip unreadable partitions", () => {
  const v = (size, score, issue) => ({ size, issue, roots: [root("", null, score)] });
  assert.equal(bestVolume([v(50, 0), v(1000, 0), v(500, 11), v(500, 12, "locked")]), 2);
  assert.equal(bestVolume([v(50, 0), v(80, 0)]), 1);
  assert.equal(bestVolume([v(50, 10, "unreadable")]), -1);
  assert.equal(bestVolume([]), -1);
});

test("drive letters only group unambiguous siblings under one source", () => {
  const e = root("Host/E", "E");
  assert.deepEqual(mapRoot([c, d, e, root("Host/D$", "D"), root("Other/F", "F")], c, "").siblings, {
    E: "Host/E",
  });
  assert.deepEqual(mapRoot([c, d], c, "D").siblings, {});
  assert.deepEqual(mapRoot([c, d], undefined, "").siblings, {});
  assert.deepEqual(mapRoot([c, d], c, "F").siblings, { D: "Host/D" });
});

test("use evidence layout first, then a case hint and finally its filesystem", () => {
  assert.equal(preferredShell(mapRoot([c], c, "", "Linux", "ext4").system), "powershell");
  assert.equal(preferredShell(mapRoot([], undefined, "", "macOS", "NTFS").system), "zsh");
  assert.equal(preferredShell(mapRoot([], undefined, "", undefined, "ext4").system), "bash");
  assert.equal(preferredShell(mapRoot([], undefined, "", undefined, "APFS").system), "zsh");
  assert.equal(preferredShell(mapRoot([], undefined, "", undefined, "FAT").system), undefined);
  assert.equal(promptFor("powershell", "C:\\"), "PS C:\\>");
  assert.equal(promptFor("bash", "/etc"), "/etc $");
  assert.equal(promptFor("zsh", "/Users"), "/Users %");
});

test("Tab resolves relative and absolute arguments without running expressions", () => {
  const ps = (line) => pathRequest(line, "C:\\Windows", "powershell", windows);
  assert.deepEqual(ps("cd C:\\Windows\\Te").query, { components: ["Host", "C", "Windows"], prefix: "Te" });
  assert.deepEqual(ps("cd Te").query, ps("cd C:\\Windows\\Te").query);
  assert.deepEqual(ps("cd D:/").query, { components: ["Host", "D"], prefix: "" });
  assert.equal(ps("cd E:/"), undefined);
  assert.equal(ps("cd ..\\..\\x"), undefined);
  assert.equal(ps("cd $HOME"), undefined);
  const match = ps("cd C:\\Pro");
  assert.equal(match.option({ name: "Program Files", folder: true })[0].apply, "'C:\\Program Files\\'");
  assert.deepEqual(match.option({ name: "a;echo danger", folder: true }), []);
  assert.deepEqual(match.option({ name: "$(call)", folder: false }), []);
  const sh = (line) => pathRequest(line, "/var/log", "bash", bash);
  assert.deepEqual(sh("cat ../tmp/n").query, { components: ["var", "tmp"], prefix: "n" });
  assert.equal(sh("cd /usr/bin"), undefined);
  assert.deepEqual(sh("cd /evidence/usr/").query, { components: ["usr"], prefix: "" });
  assert.equal(sh("cat /../../x"), undefined);
  assert.deepEqual(sh("cd /").option({ name: "usr", folder: true }), []);
});

test("console neutralizes control characters and preserves history source", () => {
  assert.equal(consoleText([["hi\x1b", "ok"], ["\u202e.txt"]]), "hi�\tok\n�.txt");
  const entry = { source: "disk.E01", volume: 1, volume_folder: "Volume-02", language: "powershell" };
  assert.equal(sourceLabel(entry), "disk.E01 · Volume-02");
  assert.equal(
    sourceLabel({ ...entry, mount: windows, terminal: "id" }),
    "disk.E01 · Volume-02 · Host/C as C:\\ · Terminal",
  );
  assert.match(commandHint("powershell", "Get-Process"), /Get-VHEvent/);
  assert.match(commandHint("bash", "ps aux"), /Offline evidence/);
});

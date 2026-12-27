import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { createInterface } from "node:readline";
import { resolve } from "node:path";
import { mkdtemp, mkdir, writeFile, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { mapRoot, bestVolume } from "../src/labPaths.ts";

const app = process.env.LAB_APP ?? resolve("src-tauri/target/release/vamphunt.exe");
function reader(t) {
  const proc = spawn(app, ["--script-lab-reader"], { windowsHide: true, timeout: 120000 });
  t.after(async () => {
    if (proc.exitCode !== null || proc.signalCode) return;
    await new Promise((done) => {
      proc.once("exit", done);
      proc.kill();
    });
  });
  const lines = createInterface({ input: proc.stdout })[Symbol.asyncIterator]();
  proc.stdin.on("error", () => {});
  return async (input) => {
    proc.stdin.write(JSON.stringify(input) + "\n");
    const line = await lines.next();
    assert.ok(!line.done, "Reader closed");
    const answer = JSON.parse(line.value);
    if (answer.Err) throw new Error(answer.Err);
    return answer.Ok;
  };
}
async function fixture(t, files, language) {
  const root = await mkdtemp(resolve(tmpdir(), "vh-shell-"));

  const source = resolve(root, "Evidence");
  for (const [path, content] of Object.entries(files)) {
    await mkdir(resolve(source, path, ".."), { recursive: true });
    await writeFile(resolve(source, path), content);
  }
  const { roots } = await reader(t)({ probe: { source, image: false } });
  const mount = mapRoot(roots, roots[0], "");
  const job = { case: root, source, volume: null, language, mount, terminal: randomUUID() };
  const send = reader(t);
  t.after(() => rm(root, { recursive: true, force: true, maxRetries: 5 }));
  const run = async (code, extra = {}) => send({ ...job, code, ...extra });
  return { job, run };
}
test("PowerShell maps explicit sibling drives and keeps state only within the selected source", async (t) => {
  const { job, run } = await fixture(
    t,
    { "Host/C/Windows/Temp/Test One.TXT": "example", "Host/D/log.txt": "other" },
    "powershell",
  );
  assert.deepEqual(job.mount, { drive: "C", root: "Host/C", siblings: { D: "Host/D" }, system: "Windows" });
  const first = await run("cd C:\\windows\\TEMP; $value = 41; ls -Force -Name");
  assert.equal(first.error, null);
  assert.equal(first.cwd.toLowerCase(), "c:\\windows\\temp");
  assert.match(first.rows.flat().join(" "), /Test One\.TXT/);
  const next = await run("$value+1; Get-Content 'test one.txt'; cat D:\\log.txt; $env:SystemRoot");
  assert.deepEqual(next.rows.flat().filter(Boolean), ["42", "example", "other", "C:\\Windows"]);
  assert.ok((await run("Set-Content 'test one.txt' 'changed'")).error);
  assert.equal(await readFile(resolve(job.source, "Host/C/Windows/Temp/Test One.TXT"), "utf8"), "example");
  assert.match((await run("Get-Process")).error, /live processes/);
  assert.ok((await run("cd C:\\missing")).error);
  assert.equal((await run("pwd")).cwd, first.cwd);
  await assert.rejects(run("pwd", { source: job.case }), /context changed/i);
});
for (const language of ["bash", "zsh", "powershell"]) {
  test(language + " starts in the chosen evidence folder without interpreting its name", async (t) => {
    const folder = "sample ' $(echo test)";
    const { job, run } = await fixture(t, { ["Windows/Temp/" + folder + "/example.txt"]: "ok" }, language);
    job.mount.start = ["Windows", "Temp", folder];
    const res = await run("pwd");
    assert.equal(res.error, null);
    assert.equal(
      res.cwd.replaceAll("\\", "/"),
      (language === "powershell" ? "C:" : "") + "/Windows/Temp/" + folder,
    );
  });
}
for (const [language, system, dir] of [
  ["bash", "Linux", "var/log"],
  ["zsh", "macOS", "Users/demo"],
]) {
  test(language + " uses evidence for absolute paths and does not leak runtime data", async (t) => {
    const files = { "host/etc/passwd": "test account\n", ["host/" + dir + "/file.log"]: "sample\n" };
    if (language === "zsh") {
      files["host/etc/zsh/zshenv"] = "print STARTUP";
      files["host/Library/example"] = "example";
      files["host/private/var/log/server.log"] = "mac\n";
    }
    const { job, run } = await fixture(t, files, language);
    assert.equal(job.mount.system, system);
    assert.equal(job.mount.root, "host");
    const first = await run("pwd; cd /" + dir + "; var=42; cat /etc/passwd");
    assert.equal(first.error, null);
    assert.equal(first.cwd, "/" + dir);
    assert.deepEqual(first.rows.flat(), ["/", "test account"]);
    assert.deepEqual((await run('echo "$var"; cat file.log')).rows.flat(), ["42", "sample"]);
    if (language === "zsh") assert.deepEqual((await run("cat /var/log/server.log")).rows.flat(), ["mac"]);
    if (language === "zsh")
      assert.deepEqual((await run("cat /etc/zsh/zshenv")).rows.flat(), ["print STARTUP"]);
    assert.match((await run("ps")).error, /offline evidence/);
    assert.ok((await run("echo changed >file.log")).error);
    assert.ok((await run("cat /etc/hostname")).error);
    assert.equal((await run("exit")).ended, true);
    assert.equal(await readFile(resolve(job.source, "host", dir, "file.log"), "utf8"), "sample\n");
  });
}
test(
  "native paths work on a selected image with its original stamp",
  { skip: !process.env.LAB_IMAGES },
  async (t) => {
    const source = resolve(process.env.LAB_IMAGES, "ext4.vmdk");
    const { volumes, selection } = await reader(t)({ probe: { source, image: true } });
    const volume = bestVolume(volumes),
      v = volumes[volume];
    const job = {
      source,
      case: tmpdir(),
      language: "bash",
      volume,
      selection,
      volume_folder: v.folder,
      mount: mapRoot(v.roots, v.roots[0], "", undefined, v.filesystem),
    };
    const res = await reader(t)({ ...job, code: "cd /home/faux; cat hello.txt" });
    assert.equal(res.error, null);
    assert.equal(res.rows[0][0], "Hello, world!");
    await assert.rejects(reader(t)({ ...job, code: "pwd", selection: "stale" }), /changed/);
  },
);

test(
  "PowerShell navigates Windows Temp on the lab disk image",
  { skip: !process.env.LAB_WIN_IMAGE },
  async (t) => {
    const source = process.env.LAB_WIN_IMAGE;
    const { volumes, selection } = await reader(t)({ probe: { source, image: true } });
    const volume = bestVolume(volumes),
      v = volumes[volume];
    const mount = mapRoot(v.roots, v.roots[0], "", undefined, v.filesystem);
    assert.equal(mount.system, "Windows");
    const job = {
      source,
      case: tmpdir(),
      language: "powershell",
      terminal: randomUUID(),
      volume,
      selection,
      volume_folder: v.folder,
      mount,
    };
    const send = reader(t);
    job.mount.start = ["Windows", "Temp"];
    const res = await send({ ...job, code: "pwd" });
    assert.equal(res.error, null);
    assert.equal(res.cwd, "C:\\Windows\\Temp");
    const listing = await send({ ...job, code: "dir -Force" });
    assert.equal(listing.error, null);
    assert.match(listing.rows.flat().join(" "), /LastWriteTimeUtc/);
    const dir = await send({ ...job, code: "dir -Force -Name" });
    assert.equal(dir.error, null);
    assert.ok(dir.rows.length);
    const completion = {
      language: "powershell",
      volume,
      volume_folder: v.folder,
      selection,
      components: [...mount.root.split("/").filter(Boolean), "windows", "TEMP"],
      prefix: "",
    };
    const results = await reader(t)({ probe: { source, image: true, completion } });
    assert.deepEqual(results.map((x) => x.name).sort(), dir.rows.flat().sort());
  },
);

test("Linux image links stay in the selected root", { skip: !process.env.LAB_LINKS }, async (t) => {
  const source = process.env.LAB_LINKS;
  const { volumes, selection } = await reader(t)({ probe: { source, image: true } });
  const v = volumes[0];
  const job = {
    source,
    case: tmpdir(),
    language: "bash",
    volume: 0,
    selection,
    volume_folder: v.folder,
    mount: mapRoot(v.roots, v.roots[0], ""),
  };
  const res = await reader(t)({ ...job, code: "cat /home/relative /link /absolute\ntest ! -e /outside" });
  assert.equal(res.error, null);
  assert.deepEqual(res.rows.flat(), ["hello", "hello", "hello"]);
  assert.ok(res.exclusions.some((s) => s.includes("/outside")));
});

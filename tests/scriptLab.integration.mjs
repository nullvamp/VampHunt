// Run with Node 24, the packaged executable and Windows Hypervisor Platform enabled.
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtemp, mkdir, writeFile, readFile, readdir, symlink, copyFile, rm } from "node:fs/promises";
import { once } from "node:events";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { templates } from "../src/labModel.ts";

const app = process.env.LAB_APP ?? resolve("src-tauri/target/release/vamphunt.exe");

function query(job, browse = false, env = process.env, allowPartialError = false) {
  return new Promise((done, fail) => {
    const child = spawn(app, [browse ? "--browse-disk-image" : "--script-lab-reader"], {
      env,
      windowsHide: true,
      timeout: 90000,
    });
    let output = "";
    child.once("error", fail);
    child.stdin.once("error", fail);
    child.stdout.setEncoding("utf8").on("data", (chunk) => {
      output += chunk;
      if (browse && output.endsWith("\n")) child.stdin.end();
    });
    child.once("close", (code) => {
      if (code !== 0) return fail(new Error("Reader exited with " + code));
      try {
        const result = JSON.parse(output);
        if (result.Err || (result.Ok?.error && !allowPartialError))
          return fail(new Error(result.Err || result.Ok.error));
        done(result.Ok);
      } catch (error) {
        fail(error);
      }
    });
    // Closing stdin before the reply tells the reader that the app exited.
    child.stdin.write(JSON.stringify(job) + "\n");
  });
}

test("each built-in template runs in the compiled reader", { concurrency: 2 }, async (t) => {
  const base = await mkdtemp(resolve(tmpdir(), "vamphunt-lab-"));
  t.after(() => rm(base, { recursive: true, force: true }));
  const source = resolve(base, "source");
  await mkdir(resolve(source, "logs"), { recursive: true });
  await mkdir(resolve(base, "DATABASE"));
  await writeFile(resolve(source, "note.txt"), "test");
  await writeFile(resolve(source, "logs", "auth.log"), "failed\nother\nFailed\n");
  const db = new DatabaseSync(resolve(base, "DATABASE", "vamphunt.db"));
  try {
    db.exec("CREATE TABLE events(id, artifact_type, event_type, timestamp_utc, summary, process)");
    db.exec("INSERT INTO events VALUES(42,'evtx','start','2026-01-01T00:00:00Z','test','test.exe')");
  } finally {
    db.close();
  }
  const checks = [];
  for (const language of ["powershell", "bash", "zsh", "python", "sql"]) {
    const shell = language === "bash" || language === "zsh";
    for (const template of templates(language)) {
      checks.push(
        t.test(language + " / " + template.title, async () => {
          const mount = shell || language === "powershell" ? {
            root: "",
            drive: "C",
            system: { bash: "Linux", zsh: "macOS", powershell: "Windows" }[language],
            siblings: {},
          } : null;
          const result = await query({ case: base, source, volume: null, language, mount, code: template.code });
          assert.equal(result.skipped, 0);
          if (template.title === "Read a file") assert.deepEqual(result.rows, [["test"]]);
          if (template.title === "Count files")
            assert.equal(result.rows[0][shell ? 0 : result.columns.indexOf("Count")], "2");
          if (template.title === "Search text") {
            const lines = result.rows.map((r) =>
              shell ? r[0].match(/:(\d+):/)?.[1] : r[result.columns.indexOf("LineNumber")],
            );
            assert.deepEqual(lines, ["1", "3"]);
          }
          if (template.title === "Hash a file") {
            const hash = shell
              ? result.rows[0][0].split(" ")[0]
              : result.rows[0][result.columns.indexOf("Hash")];
            assert.equal(hash.toLowerCase(), createHash("sha256").update("test").digest("hex"));
          }
          if (template.title === "Parsed case events")
            assert.equal(result.rows[0][result.columns.indexOf("id")], "42");
          if (template.title === "Recent events") assert.equal(result.rows[0][0], "42");
        }),
      );
    }
  }
  await Promise.all(checks);
});

test("isolated jobs can read bytes and case rows, cannot write evidence, and start clean", async (t) => {
  const base = await mkdtemp(resolve(tmpdir(), "vamphunt-vm-"));
  t.after(() => rm(base, { recursive: true, force: true }));
  const source = resolve(base, "evidence");
  await mkdir(source);
  await mkdir(resolve(base, "DATABASE"));
  await mkdir(resolve(base, "PROCESSED"));
  const outside = resolve(base, "outside.txt");
  await writeFile(outside, "outside");
  const payload = Buffer.alloc(1024 * 1024, 52);
  await writeFile(resolve(source, "large.bin"), payload);
  await writeFile(resolve(source, "small.txt"), "hello");
  const parser = resolve(base, "PROCESSED", "test.db");
  const records = new DatabaseSync(parser);
  try {
    records.exec(
      "CREATE TABLE registry_values(value_name,value_data);INSERT INTO registry_values VALUES('Run','demo')",
    );
  } finally {
    records.close();
  }
  const db = new DatabaseSync(resolve(base, "DATABASE", "vamphunt.db"));
  try {
    db.exec(
      "CREATE TABLE events(id INTEGER PRIMARY KEY,source_database,source_table,source_sql_rowid INTEGER);CREATE TABLE detection_leads(id, title);INSERT INTO detection_leads VALUES(1,'sample');CREATE TABLE relationships(id,relation);INSERT INTO relationships VALUES(1,'parent')",
    );
    db.prepare("INSERT INTO events VALUES(1,?,'registry_values',1)").run(parser);
    db.exec(
      "WITH RECURSIVE n(id) AS (VALUES(2) UNION ALL SELECT id+1 FROM n WHERE id<520) INSERT INTO events SELECT id,NULL,'other',NULL FROM n",
    );
  } finally {
    db.close();
  }
  const request = { case: base, source, volume: null };
  const run = await query({
    ...request,
    language: "python",
    code:
      "import os,errno,time,vh,subprocess\n" +
      "from pathlib import Path\n" +
      'assert os.getuid() != 0 and os.listdir("/sys/class/net")==["lo"]\n' +
      'assert not os.getenv("USERPROFILE") and not Path("/mnt/c").exists()\n' +
      'assert not (vh.evidence.parent/"outside.txt").exists()\n' +
      'assert (vh.evidence/"small.txt").read_text()=="hello"\n' +
      'try:\n    (vh.evidence/"small.txt").write_text("oops")\n    raise AssertionError("writable")\n' +
      "except OSError as e:\n    assert e.errno in (errno.EROFS,errno.EACCES)\n" +
      'Path("/work/scratch").write_text("temporary")\n' +
      "time.sleep(1)\n" +
      'assert next(vh.registry())["value_name"]=="Run"\n' +
      'assert next(vh.connections())["relation"]=="parent"\n' +
      'assert next(vh.matches())["title"]=="sample"\n' +
      "assert sum(1 for event in vh.events())==520\n" +
      'assert subprocess.check_output(["wc","-c","/evidence/large.bin"]).split()[0]==b"1048576"\n' +
      'vh.emit({"Hash":vh.file_hash(vh.evidence/"large.bin")})',
  });
  assert.equal(run.skipped, 0);
  assert.equal(run.rows[0][0], createHash("sha256").update(payload).digest("hex"));
  const next = await query({
    ...request,
    language: "bash",
    code: 'set -eu\ntest ! -e /work/scratch\nfor item in "$Evidence"/*.txt; do cat "$item"; done',
  });
  assert.deepEqual(next.rows, [["hello"]]);
  await assert.rejects(
    query({ ...request, language: "powershell", code: "exit 7" }),
    /Script exited with status 7/,
  );
  const ps = await query({
    ...request,
    language: "powershell",
    code: 'function Find-Record { foreach ($record in Get-VHRegistry) { if ($record.value_name -eq "Run") { $record.value_data } } }\nFind-Record',
  });
  assert.deepEqual(ps.rows, [["demo"]]);
  assert.deepEqual(await readFile(resolve(source, "large.bin")), payload);
  assert.equal(await readFile(resolve(source, "small.txt"), "utf8"), "hello");
  assert.equal(await readFile(outside, "utf8"), "outside");
});

async function fixture(t) {
  const base = await mkdtemp(resolve(tmpdir(), "vh lab-"));
  t.after(() => rm(base, { recursive: true, force: true }));
  const source = resolve(base, "Source files");
  await mkdir(source);
  await mkdir(resolve(base, "AUDIT"));
  await writeFile(
    resolve(base, "case.json"),
    JSON.stringify({
      id: "LAB",
      name: "Offline test",
      examiner: "Test",
      path: base,
      created_utc: "2026-01-01T00:00:00Z",
    }),
  );
  return { case: base, source, volume: null };
}
const digest = async (file) =>
  createHash("sha256")
    .update(await readFile(file))
    .digest("hex");

test("missing pipeline commands fail and zero matches remain valid", async (t) => {
  const job = await fixture(t);
  await writeFile(resolve(job.source, "auth.log"), "normal login\n");
  for (const language of ["bash", "zsh"]) {
    const run = (code) => query({ ...job, language, code });
    await assert.rejects(
      run('tool=mdfind\n"$tool" test | wc -l\necho done'),
      /status 127[\s\S]+sh.*mdfind.*find/,
    );
    await assert.rejects(run("false | wc -l\necho done"), /status 1/);
    assert.deepEqual((await run('find "$Evidence" -name "*.missing" | wc -l')).rows, [["0"]]);
    assert.deepEqual((await run(templates(language).find((x) => x.title === "Search text").code)).rows, []);
  }
  await assert.rejects(
    query({ ...job, language: "powershell", code: "Get-WinEvent | Measure-Object" }),
    /PowerShell.*Get-WinEvent/i,
  );
  await assert.rejects(
    query({ ...job, language: "powershell", code: "/bin/false | Measure-Object" }),
    /status 1/,
  );
});

test("Zsh glob qualifiers, unicode paths, junction exclusions and full access log", async (t) => {
  const job = await fixture(t);
  const dir = resolve(job.source, "سجلات اختبار");
  await mkdir(dir);
  const file = resolve(dir, "Résumé 01.log");
  await writeFile(file, "ok");
  const original = await digest(file);
  const outside = resolve(job.case, "unrelated");
  await mkdir(outside);
  await writeFile(resolve(outside, "secret.log"), "outside");
  for (let i = 0; i < 12; i++) await symlink(outside, resolve(dir, "link " + i), "junction");
  const result = await query({
    ...job,
    language: "zsh",
    code: '[[ -n "$ZSH_VERSION" ]]\nfiles=("$Evidence"/**/*.log(ND.))\nprint -r -- "$files[1]"\ncat "$files[1]"',
  });
  assert.deepEqual(result.rows, [["/evidence/سجلات اختبار/Résumé 01.log"], ["ok"]]);
  assert.equal(result.excluded, 12);
  assert.equal(result.exclusions.length, 8);
  assert.equal(result.skipped, 0);
  const log = await readFile(resolve(job.case, result.access_log), "utf8");
  const entries = log
    .trim()
    .split("\n")
    .map((row) => JSON.parse(row));
  assert.equal(entries.length, 12);
  assert.ok(
    entries.every(
      (row) =>
        row.status === "excluded" &&
        row.path.startsWith("/evidence/سجلات اختبار/link ") &&
        /link/i.test(row.reason),
    ),
  );
  assert.equal(await digest(file), original);
});

test("result preview clips large output without reporting a clean empty search", async (t) => {
  const result = await query({ ...(await fixture(t)), language: "bash", code: "seq 2500" });
  assert.equal(result.rows.length, 2000);
  assert.equal(result.matched, 2500);
  assert.equal(result.more, true);
});

test("binary and XML Apple preferences work without parsing the case first", async (t) => {
  const job = await fixture(t);
  const binary = resolve(job.source, "Binary.plist");
  const xml = resolve(job.source, "Text.plist");
  await writeFile(
    binary,
    Buffer.from("YnBsaXN0MDDRAQJXRXhhbXBsZRAqCAsTAAAAAAAAAQEAAAAAAAAAAwAAAAAAAAAAAAAAAAAAABU=", "base64"),
  );
  await writeFile(
    xml,
    '<?xml version="1.0"?><plist version="1.0"><dict><key>Example</key><integer>42</integer></dict></plist>',
  );
  const before = await Promise.all([digest(xml), digest(binary)]);
  const result = await query({
    ...job,
    language: "bash",
    code: 'vh plist "$Evidence/Binary.plist" | jq -r .Value.Example\nvh plist "$Evidence/Text.plist" | jq -r .Value.Example\nplistutil -i "$Evidence/Binary.plist" -f xml | grep -c "<integer>42</integer>"',
  });
  assert.deepEqual(result.rows, [["42"], ["42"], ["1"]]);
  assert.deepEqual(await Promise.all([digest(xml), digest(binary)]), before);
});

test(
  "a restricted folder is identified even when the script handles the error",
  { skip: process.platform !== "win32" },
  async (t) => {
    const job = await fixture(t);
    const restricted = resolve(job.source, "Restricted folder");
    await mkdir(restricted);
    const options = { encoding: "utf8", windowsHide: true };
    const sid = execFileSync("whoami.exe", ["/user", "/fo", "csv", "/nh"], options).match(/S-1-[\d-]+/)[0];
    const acl = (...args) => execFileSync("icacls.exe", [restricted, ...args], options);
    acl("/deny", "*" + sid + ":(RD)");
    try {
      const result = await query({
        ...job,
        language: "python",
        code: 'import os\nfor attempt in range(2):\n    try:\n        os.listdir("/evidence/Restricted folder")\n    except OSError:\n        print("partial")',
      });
      assert.equal(result.skipped, 1);
      assert.match(result.warnings.join(" "), /Restricted folder.*permission denied/i);
      assert.ok(result.access_log);
    } finally {
      acl("/remove:d", "*" + sid);
    }
  },
);

test(
  "Windows sharing violations count once and retain the path on failure",
  { skip: process.platform !== "win32" },
  async (t) => {
    const job = await fixture(t);
    const file = resolve(job.source, "Locked file.txt");
    await writeFile(file, "locked sample");
    const before = await digest(file);
    const holder = spawn(
      "powershell.exe",
      [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "$f=[IO.File]::Open($env:VH_LOCK_FIXTURE,'Open','Read','None');try{[Console]::WriteLine('ready');[void][Console]::ReadLine()}finally{$f.Dispose()}",
      ],
      { env: { ...process.env, VH_LOCK_FIXTURE: file }, windowsHide: true, timeout: 90000 },
    );
    const closed = once(holder, "close");
    try {
      const [ready] = await Promise.race([once(holder.stdout, "data"), closed]);
      assert.equal(String(ready).trim(), "ready");
      const result = await query(
        { ...job, language: "bash", code: 'cat "/evidence/Locked file.txt" | wc -l' },
        false,
        process.env,
        true,
      );
      assert.match(result.error, /status 1/);
      assert.equal(result.skipped, 1);
      assert.equal(result.rows.length, 0);
      assert.match(result.warnings[0], /Locked file.txt.*Locked by another program/);
      const log = await readFile(resolve(job.case, result.access_log), "utf8");
      assert.equal(JSON.parse(log).path, "/evidence/Locked file.txt");
    } finally {
      holder.stdin.end();
      await closed;
    }
    assert.equal(await digest(file), before);
  },
);

test(
  "a clean profile can install and repair the bundled runtime offline",
  { skip: process.platform !== "win32" },
  async (t) => {
    const job = await fixture(t);
    const profile = resolve(job.case, "clean-profile");
    const env = { ...process.env, LOCALAPPDATA: profile };
    const run = () => query({ ...job, language: "zsh", code: 'print -r -- "$ZSH_VERSION"' }, false, env);
    assert.match((await run()).rows[0][0], /^5\./);
    const root = resolve(profile, "VampHunt", "ScriptLab");
    const [version] = await readdir(root);
    assert.match(version, /^[0-9a-f]{16}$/);
    const kernel = resolve(root, version, "kernel");
    const hash = await digest(kernel);
    await writeFile(kernel, "damaged test copy");
    assert.match((await run()).rows[0][0], /^5\./);
    assert.equal(await digest(kernel), hash);
  },
);

test("direct readers agree on known offline samples", { skip: !process.env.LAB_SAMPLES }, async (t) => {
  const job = await fixture(t);
  const files = ["NTUSER.DAT", "Security.evtx", "Test.plist"];
  for (const file of files) await copyFile(resolve(process.env.LAB_SAMPLES, file), resolve(job.source, file));
  const hashes = () => Promise.all(files.map((f) => digest(resolve(job.source, f))));
  const before = await hashes();
  const scripts = {
    powershell:
      '(Read-VHPlist "$Evidence/Test.plist").Value.Example\n(Read-VHHive "$Evidence/NTUSER.DAT").Subkey\n(Read-VHEvtx "$Evidence/Security.evtx" | Select-Object -First 1).EventID',
    python:
      'import vh\nprint(vh.plist(vh.evidence/"Test.plist")["Example"])\nprint(next(vh.hive(vh.evidence/"NTUSER.DAT"))["Subkey"])\nprint(next(vh.evtx(vh.evidence/"Security.evtx"))["EventID"])',
    zsh: "vh plist /evidence/Test.plist | jq -r .Value.Example\nvh hive /evidence/NTUSER.DAT | jq -r .Subkey\nvh evtx /evidence/Security.evtx | jq -sr '.[0].EventID'",
  };
  for (const [language, code] of Object.entries(scripts)) {
    const result = await query({ ...job, language, code });
    assert.deepEqual(result.rows, [["42"], ["Software"], ["4688"]]);
    assert.equal(result.skipped, 0);
  }
  assert.deepEqual(await hashes(), before);
});

for (const [name, language, code, expected] of [
  ["ntfs.raw", "powershell", "(Get-FileHash -LiteralPath '/evidence/$MFT').Hash", /^[A-F0-9]{64}$/],
  ["ext4.vmdk", "bash", "cat /evidence/home/faux/hello.txt", /^Hello, world!$/],
  ["apfs.raw", "zsh", 'files=("$Evidence"/**/*(ND.))\nprint $#files', /^7$/],
  ["hfsplus.raw", "zsh", 'files=("$Evidence"/**/*(ND.))\nprint $#files', /^12$/],
  ["Recovery.dd", "bash", 'rg -c "192[.]0[.]2[.]7" /evidence/var/log/auth.log', /^4$/],
])
  test("read-only disk image / " + name, { skip: !process.env.LAB_IMAGES }, async (t) => {
    const job = await fixture(t);
    const source = resolve(process.env.LAB_IMAGES, name);
    const before = await digest(source);
    const { selection, volumes } = await query({ action: "open", source }, true);
    const disk = { ...job, source, volume: 0, volume_folder: volumes[0].folder, selection };
    const result = await query({ ...disk, language, code });
    assert.match(result.rows[0][0], expected);
    assert.equal(result.skipped, 0);
    if (name === "Recovery.dd") {
      assert.equal(result.excluded, 2);
      await assert.rejects(
        query({ ...disk, language: "bash", code: "touch /evidence/newfile" }),
        /read-only|permission denied/i,
      );
    }
    assert.equal(await digest(source), before);
  });

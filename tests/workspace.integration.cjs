// Run after npm run build with Playwright and Chrome available.
// Only the desktop bridge is mocked. No case or evidence files are opened.
const { test } = require("node:test");
const { chromium } = require(process.env.PLAYWRIGHT_PATH || "playwright");
const fs = require("node:fs"),
  path = require("node:path");
const assert = require("node:assert/strict");
const dist = path.resolve("dist");
async function exercise(failed) {
  const browser = await chromium.launch({
    channel: "chrome",
    headless: true,
    args: ["--disable-background-networking"],
  });
  try {
    const p = await browser.newPage({ viewport: { width: 1420, height: 890 }, reducedMotion: "reduce" });
    p.setDefaultTimeout(10000);
    const errors = [];
    p.on("pageerror", (e) => errors.push(e.message));
    await p.route("**/*", (r) => {
      const u = new URL(r.request().url());
      if (u.origin !== "https://vh.test") return r.abort();
      const file = path.join(dist, u.pathname === "/" ? "index.html" : u.pathname);
      if (!file.startsWith(dist + path.sep)) return r.abort();
      return fs.existsSync(file) ? r.fulfill({ path: file }) : r.abort();
    });

    const source = "C:\\demo.E01";
    const calls = [];
    await p.exposeFunction("execute", async (job) => {
      calls.push(job);
      return {
        result: {
          cwd: "C:\\Windows\\Temp",
          rows: [["sample.txt"]],
          more: false,
          skipped: 0,
          excluded: 0,
          checked: 1,
          matched: 1,
        },
        entry: { ...job, started: "2026-12-27T10:00:00Z", elapsed: 5, matched: 1 },
      };
    });
    await p.addInitScript(
      ({ data, failed }) => {
        const c = {
          name: "Image review",
          id: "CASE-20261223-190715-WEB-LAB-01",
          examiner: "IR Team",
          path: "C:\\DFIR\\Cases\\WEB-LAB-01",
          created_utc: "2026-12-23T19:07:15Z",
        };
        localStorage.setItem("vamphunt:cases", JSON.stringify([c]));
        localStorage.setItem("vamphunt:update-checks", "off");
        const root = c.path + "\\EVIDENCE\\C-20261223-190817";
        const inputs = [
          ["evtx", "Windows event logs", "Security.evtx", 109802],
          ["evtx", "Windows event logs", "Application.evtx", 92258],
          ["evtx", "Windows event logs", "Microsoft-Windows-Sysmon%4Operational.evtx", 80244],
          ["prefetch", "Prefetch", "SYNC.EXE-FA142DB4.pf", 45828],
          ["mft", "Master File Table", "$MFT", 61323],
        ];
        const artifacts = inputs.map(([parser, kind, name, size]) => ({
          parser,
          kind,
          path: root + "\\Windows\\" + name,
          size,
          confidence: "verified",
        }));
        const inventory = {
          disk_image: {
            source: data,
            format: "E01",
            volumes: [],
            files: 8,
            parts: [],
            sha256: "aaa",
            virtual_bytes: 5000000,
            source_bytes: 5000000,
            bytes: 10504,
            layout: "MBR",
          },
          profile: { checked: true, system: "Windows" },
          files: 27,
          bytes: 2412617,
          has_readable_evidence: true,
          detected: { "Windows event logs": 3, Prefetch: 1, "Master File Table": 1 },
          artifacts,
          truncated: false,
          unreadable: 0,
        };
        window.__TAURI_INTERNALS__ = {
          metadata: { currentWindow: { label: "main" }, currentWebview: { label: "main" } },
          transformCallback: () => 1,
          unregisterCallback: () => {},
          convertFileSrc: (s) => s,
          invoke: async (cmd, args) => {
            window.lastargs = window.lastargs || {};
            window.lastargs[cmd] = args;
            switch (cmd) {
              case "relationship_edges":
                return [
                  {
                    source_type: "user",
                    source_value: "IR Team",
                    target_type: "host",
                    target_value: "WEB-LAB-01",
                    relation: "logged_on",
                    event_count: 1,
                  },
                ];
              case "detection_status":
                return {
                  folders: [],
                  ready: true,
                  yara_rules: 5136,
                  sigma_rules: 120,
                  hayabusa_rules: 146,
                  chainsaw_rules: 23,
                  correlation_rules: 111,
                };
              case "detection_page": {
                const rows = [
                  {
                    id: 2,
                    engine: "VampHunt",
                    rule_id: "VH-1",
                    title: "Local account sign-in",
                    severity: "High",
                    target: "WEB-LAB-01",
                    source: "Local folder",
                    supporting_events: 1,
                    review: window.review || "Unreviewed",
                  },
                  {
                    id: 3,
                    engine: "YARA-X",
                    rule_id: "VH-2",
                    title: "Temporary file",
                    severity: "Low",
                    target: "C:\\Windows\\Temp\\sample.txt",
                    source: "Folder A | Folder B",
                    from_folder: true,
                    supporting_events: 0,
                    review: "Unreviewed",
                  },
                ].filter((row) => args.filter.severity === "All" || row.severity === args.filter.severity);
                return {
                  counts: { total: 2, levels: { High: 1, Low: 1 } },
                  page: 0,
                  page_size: 25,
                  total: rows.length,
                  engines: ["VampHunt", "YARA-X"],
                  sources: ["Local folder"],
                  rows,
                };
              }
              case "detection_source": {
                if (window.delaySource) {
                  window.delaySource = false;
                  await new Promise((resolve) => { window.resumeSource = resolve; });
                }
                const reason = args.leadId === 2 ? "Sign-in record" : "File record";
                return {
                  text: JSON.stringify({ reason }),
                  more: false,
                  details: { reason, sections: [], records: [], more: false },
                };
              }
              case "review_lead":
                window.review = args.status;
                return;
              case "linked_events":
                return [3];
              case "event_filter_options":
                return {
                  artifact_types: ["evtx"],
                  event_types: ["logon_success"],
                  hosts: ["WEB-LAB-01"],
                  users: ["IR Team"],
                };
              case "export_filtered_csv":
                return "REPORTS/filtered.csv";

              case "lab_runtime":
                return { ready: true, installed: true, version: "1.0" };
              case "lab_history":
                return [];
              case "lab_layout":
                if (!args.probe.source) throw Error("Missing path");
                if (args.probe.completion) return [{ name: "Temp", folder: true }];
                return {
                  selection: "demo",
                  volumes: [
                    {
                      folder: "Boot",
                      size: 123,
                      filesystem: "FAT",
                      roots: [{ path: "", system: "Unknown", score: 0 }],
                    },
                    {
                      folder: "Volume-03",
                      size: 999,
                      filesystem: "NTFS",
                      roots: [
                        { path: "C", system: "Windows", score: 12, drive: "C" },
                        { path: "", system: "Unknown", score: 0 },
                      ],
                    },
                  ],
                };
              case "picker_locations":
                return [];
              case "picker_list":
                return {
                  chosen: args.request.action !== "initial",
                  path: args.request.path,
                  items: [{ name: "sample.ps1", folder: false }],
                  parent: null,
                  more: false,
                  skipped: 0,
                };
              case "lab_open":
                return "Get-ChildItem $Evidence -File -Recurse | Measure-Object";
              case "browse_image": {
                let a = args.request;
                if (a.action === "open")
                  return {
                    selection: "demo",
                    format: "E01",
                    layout: "MBR",
                    size: 44444,
                    volumes: [
                      { folder: "Boot", filesystem: "FAT", size: 1200, offset: 0 },
                      { folder: "Volume-03", filesystem: "NTFS", offset: 123, size: 7777 },
                    ],
                  };
                if (a.action === "list") {
                  const i = a.trail.length;
                  return {
                    count: 1,
                    page_size: 100,
                    rows: [
                      {
                        index: 1,
                        name: ["C", "Windows", "Temp", "note.txt"][i],
                        kind: i === 3 ? "file" : "folder",
                        size: 13,
                        record: "23",
                      },
                    ],
                  };
                }
                if (a.action === "read")
                  return { size: 13, offset: 0, window: 13, data: btoa("hello world !") };
                return [];
              }
              case "run_lab":
                return window.execute(args.job);
              case "lab_export":
                return "OUTPUT/test.csv";
              case "open_case":
                return c;
              case "explore_events":
                return {
                  page: args.filter.page,
                  page_size: 100,
                  total: 300,
                  rows: Array.from({ length: 100 }, (_, n) => ({
                    id: n + 1,
                    timestamp_utc: "2026-12-09T16:15:03.1000001Z",
                    event_type: "logon_success",
                    host: "WEB-LAB-01",
                    user: "IR Team",
                    process: "powershell.exe",
                    artifact_type: "evtx",
                    source_database: "test.db",
                    source_table: "evtx",
                    source_row_id: String(n),
                    summary: "Sample",
                  })),
                };
              case "event_source_record":
                throw Error("Unexpected detail request");
              case "update_inventory":
                return { items: [], schedule: { checkedAt: 0, nextCheck: 0, limits: 0 } };
              case "vamparser_status":
                return { state: "ready", version: "0.1.0" };
              case "restore_evidence":
                return { inventory, available: true, path: root };
              case "list_findings":
              case "list_generated_reports":
                return [];
              case "list_parser_jobs": {
                if (!failed) return [];
                window.jobs =
                  window.jobs ||
                  ["evtx", "prefetch", "mft"].map((parser, index) => ({
                    job_id: "batch-aacc-3-" + index,
                    status: index === 2 ? "completed" : "failed",
                    input: index === 2 ? artifacts[4].path : root,
                    parser,
                    started_utc: "2026-12-09T16:15:00Z",
                    updated_utc: "2026-12-09T16:16:00Z",
                    phase: "Finished",
                    normalized_events: 0,
                    message: index === 2 ? "OK" : "Access denied",
                  }));
                return structuredClone(window.jobs);
              }
              case "run_parser": {
                window.retries = window.retries || [];
                window.retries.push(args.jobId);
                await new Promise((r) => setTimeout(r, 370));
                const record = {
                  ...window.jobs.find((j) => j.parser === args.parser),
                  job_id: args.jobId,
                  status: "completed",
                  normalized_events: 10,
                  message: "Ready",
                };
                window.jobs.unshift(record);
                return record;
              }

              case "investigation_overview":
                return { relationships: 1, events: 300, entities: 1 };
            }
            return null;
          },
        };
      },
      { data: source, failed },
    );
    await p.goto("https://vh.test/");
    await p.locator(".recent-case-open").click();

    const btn = (name) => p.getByRole("button", { name, exact: true });
    await p.locator(".workflow-card:enabled").nth(2).waitFor();

    const click = async (s) => p.locator(s).first().click();
    const pause = () => p.waitForTimeout(170);

    const step = (i) => p.locator(".workflow-card").nth(i).click();
    const tool = (i) => p.locator(".tool-links button").nth(i).click();
    const cursor = async (s) =>
      p
        .locator(s)
        .first()
        .evaluate((el) => getComputedStyle(el).cursor);
    if (failed) {
      await p.setViewportSize({ width: 1000, height: 680 });
      await step(2);
      await pause();
      await click(".sidebar-toggle");
      assert.ok(await p.locator(".workflow-card").nth(3).isDisabled());
      assert.ok(await p.locator(".workflow-card").nth(4).isDisabled());
      assert.equal(
        await p
          .locator(".workflow-card")
          .nth(3)
          .evaluate((el) => getComputedStyle(el).cursor),
        "not-allowed",
      );
      await p.locator(".job-group summary").last().click();
      assert.match(await p.locator(".job-group").last().innerText(), /0 events/);
      await pause();
      await click(".retry-group");
      await p.locator(".batch-progress").waitFor();
      await pause();
      await p.waitForFunction(() => window.retries?.length === 2);
      assert.deepEqual(await p.evaluate(() => window.retries.map((s) => s.split("-retry-")[0])), [
        "batch-aacc-3-0",
        "batch-aacc-3-1",
      ]);
      await p.locator(".workflow-card:enabled").nth(4).waitFor();
      assert.ok(await p.locator(".workflow-card").nth(3).isEnabled());
      assert.ok(await p.locator(".workflow-card").nth(4).isEnabled());
      await step(4);
      await step(0);
      await step(1);
      await step(2);
      await click(".updates-nav");
      await click(".updates-nav");
      await step(3);
      await p.locator(".graph-shell canvas").waitFor();
      await p.locator(".graph-stage .load-status").waitFor({ state: "hidden" });
      await tool(1);
      await tool(2);
      await tool(0);
      await tool(3);
    } else {
      await p.setViewportSize({ width: 1160, height: 750 });
      await tool(1);
      await p.locator(".event-row .event-entity").last().waitFor();
      await pause();
      const mark = await p.locator(".brand .mark svg").boundingBox();
      await btn("Collapse sidebar").locator(".lucide-arrow-left-to-line").waitFor();
      await click(".sidebar-toggle");
      await btn("Expand sidebar").locator(".lucide-arrow-right-from-line").waitFor();
      await pause();
      const newMark = await p.locator(".brand .mark svg").boundingBox();
      assert.equal(Math.round(mark.width), Math.round(newMark.width));
      assert.equal(Math.round(newMark.width), 40);
      assert.equal(await p.locator(".sidebar-nav button:visible").count(), 9);
      assert.equal(await p.locator(".sidebar-nav button:visible svg:first-child").count(), 9);
      const badCursors = await p
        .locator("button:visible:enabled")
        .evaluateAll((els) =>
          els
            .filter((el) => getComputedStyle(el).cursor !== "pointer")
            .map((el) => el.outerHTML.slice(0, 100)),
        );
      assert.deepEqual(badCursors, []);
      const host = btn("Sort by Host");
      const oldWidth = (await host.boundingBox()).width;
      await p.getByLabel("Resize Host").press("ArrowRight");
      assert.equal((await host.boundingBox()).width, Math.round(oldWidth) + 16);
      await host.press("Alt+ArrowRight");
      assert.equal(await p.locator(".col-head button").nth(3).getAttribute("aria-label"), "Sort by Host");
      await host.press("Alt+ArrowLeft");
      await click('.pager button[title="Start here in UTC"]');
      await p.locator(".jump-utc input").fill("2026-12-09T16:15");
      await click(".jump-utc button[type=submit]");
      await pause();
      assert.equal(await p.evaluate(() => lastargs.explore_events.filter.from_utc), "2026-12-09T16:15");
      await click(".scope-chips button");
      await click(".filter-toggle");
      assert.equal(await cursor(".apply-filter"), "pointer");
      await click(".apply-filter");
      await btn("Sort by Host").click();
      await pause();
      assert.equal(await p.evaluate(() => lastargs.explore_events.filter.sort), "host");
      await p.locator(".event-row:not(.event-head) .event-entity").first().click({ button: "right" });
      await btn("Include this host").click();
      await pause();
      assert.equal(await p.evaluate(() => lastargs.explore_events.filter.cells[0].value), "WEB-LAB-01");
      const page = p.locator(".page-input input");
      await page.fill("3");
      await page.press("Enter");
      await pause();
      await click('.pager button[title*="Export"]');
      await pause();
      assert.equal(await p.evaluate(() => lastargs.export_filtered_csv.filter.page), 2);
      await p.locator(".event-table").evaluate((el) => {
        el.scrollTop = 900;
        el.scrollLeft = 80;
      });
      await pause();
      await click(".case-switch");
      await click(".recent-case-open");
      await pause();
      assert.equal(await p.evaluate(() => lastargs.explore_events.filter.page), 2);
      assert.equal(await p.locator(".event-table").evaluate((el) => el.scrollTop), 900);
      assert.equal(await p.locator(".event-table").evaluate((el) => el.scrollLeft), 80);
      await tool(2);
      const inspector = p.getByRole("region", { name: "Match details" });
      const eye = p.locator(".lead-inspect").first();
      await eye.locator(".lucide-eye").waitFor();
      assert.equal(await cursor(".lead-inspect"), "pointer");
      assert.equal(await p.evaluate(() => lastargs.detection_source), undefined);
      await p.setViewportSize({ width: 1000, height: 680 });
      await btn("Expand sidebar").click();
      await p.evaluate(() => { window.delaySource = true; });
      await eye.click();
      await p.waitForFunction(() => !!window.resumeSource);
      await btn("Next match").click();
      await inspector.getByText("File record").waitFor();
      await p.evaluate(() => window.resumeSource());
      await pause();
      assert.doesNotMatch(await inspector.innerText(), /Sign-in record/);
      assert.equal(await p.locator(".lead-row.selected .lead-folder").count(), 2);
      const panelBox = await inspector.boundingBox();
      const listBox = await p.locator(".lead-list-modern").boundingBox();
      assert.ok(panelBox.x >= listBox.x + listBox.width - 1 && panelBox.y + panelBox.height <= 680);
      await btn("Raw JSON").click();
      assert.match(await inspector.locator("pre").innerText(), /File record/);
      await btn("Previous match").click();
      await inspector.getByText("Sign-in record").waitFor();
      await eye.press("ArrowDown");
      await inspector.getByText("File record").waitFor();
      await p.keyboard.press("Escape");
      await inspector.waitFor({ state: "hidden" });
      await click(".lead-row .lead-titleline strong");
      await inspector.getByText("Sign-in record").waitFor();
      await p.locator(".severity-tabs button").filter({ hasText: "Low" }).click();
      await inspector.waitFor({ state: "hidden" });
      await p.locator(".severity-tabs button").filter({ hasText: "All" }).click();
      await p.locator(".lead-row").nth(1).waitFor();
      await btn("Collapse sidebar").click();
      await p.setViewportSize({ width: 1160, height: 750 });
      await eye.click();
      await inspector.getByText("Sign-in record").waitFor();
      await p.locator(".review select").selectOption("Reviewed");
      await pause();
      assert.equal(await p.locator(".review select").inputValue(), "Reviewed");
      await click(".link-events");
      await pause();
      assert.equal(await p.evaluate(() => lastargs.explore_events.filter.lead), 2);
      await tool(2);
      await inspector.getByText("Sign-in record").waitFor();
      await click(".case-switch");
      await click(".recent-case-open");
      await inspector.getByText("Sign-in record").waitFor();
      await click(".review button");
      await pause();
      await click(".case-switch");
      await click(".recent-case-open");
      await pause();
      assert.match(await p.locator("textarea").first().inputValue(), /VH-1/);
      assert.equal(await p.locator(".compact-nav").count(), 1);
      await step(3);
      await p.locator(".graph-shell canvas").waitFor();
      await p.locator(".graph-stage .load-status").waitFor({ state: "hidden" });
      await p.getByPlaceholder("Find user, host, process, path…").fill("IR Team");
      await btn("Find").click();
      await click(".graph-inspector .show-graph");
      await p.locator(".graph-stage .load-status").waitFor({ state: "hidden" });
      await btn("Find").click();
      await pause();
      await click(".branch-links button");
      await pause();
      assert.equal(await p.evaluate(() => lastargs.explore_events.filter.edge.relation), "logged_on");
      await step(3);
      await pause();
      assert.match(await p.locator(".graph-inspector").innerText(), /IR Team/);
      await click(".case-switch");
      const work = await p.evaluate(() =>
        JSON.parse(
          localStorage.getItem(Object.keys(localStorage).find((k) => k.startsWith("vamphunt:work:"))),
        ),
      );
      assert.equal(work.graph.camera.positions.length, 2);
      assert.equal(work.graph.camera.entity.label, "IR Team");
      await click(".recent-case-open");
      await p.locator(".graph-inspector").waitFor();
      await tool(0);
      await p.locator(".ix-volume").last().click();
      for (const name of ["C", "Windows", "Temp"]) await btn("Open folder " + name).click();
      await btn("Inspect note.txt").click();
      await click(".ix-preview-title .ix-segment button:last-child");
      await click(".ix-hex b");
      await p
        .locator(".ix-hex b")
        .nth(4)
        .click({ modifiers: ["Shift"] });
      assert.equal(await p.locator(".ix-hex b.chosen").count(), 5);
      await pause();
      await btn("Back").click();
      await btn("Open folder Temp").waitFor();
      await btn("Forward").click();
      await p.locator(".ix-preview").waitFor();
      await tool(1);
      await tool(0);
      await p.locator(".ix-preview").waitFor();
      await p.locator('.ix-row[aria-label="Inspect note.txt"]').click({ button: "right" });
      await btn("Open folder in Script Lab").click();
      await p.locator(".sl-prompt").waitFor();
      await pause();
      assert.match(await p.locator(".sl-prompt").innerText(), /Windows\\Temp/);
      assert.equal(calls.length, 0);
      await btn("Editor").click();
      const editor = p.locator(".sl-editor .cm-content");
      await editor.click();
      await p.keyboard.press("Control+a");
      await p.keyboard.insertText("Get-Location # unsaved");
      await click(".case-switch");
      await click(".recent-case-open");
      await editor.waitFor();
      assert.match(await editor.innerText(), /unsaved/);
      assert.equal(calls.length, 0);
      await p.setViewportSize({ width: 1000, height: 680 });
      await tool(1);
      await p.locator(".event-table").waitFor();
      for (const expected of [72, 234]) {
        const sizes = await p.evaluate(() => {
          const sidebar = document.querySelector(".shell > aside").getBoundingClientRect();
          const work = document.querySelector(".explorer-workbench").getBoundingClientRect();
          const icons = [...document.querySelectorAll(".sidebar-nav button svg:first-child")].map((svg) =>
            svg.getBoundingClientRect(),
          );
          return {
            width: sidebar.width,
            clipped:
              work.right > innerWidth ||
              work.bottom > innerHeight ||
              icons.some(
                (r) =>
                  r.x < sidebar.x || r.right > sidebar.right || r.y < sidebar.y || r.bottom > sidebar.bottom,
              ),
          };
        });
        assert.deepEqual(sizes, { width: expected, clipped: false });
        if (expected === 72) await click(".sidebar-toggle");
      }
    }
    assert.deepEqual(errors, []);
  } finally {
    await browser.close();
  }
}
test("Work persists across navigation, collapse and reopening the case", () => exercise(false));
test("Failed batches keep later steps locked until their original slots succeed", () => exercise(true));

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  batchJobId,
  parserProgress,
  restoredProgress,
  retryJobId,
  workflowProgress,
} from "../src/workflow.ts";

const evidence = "C:\\Cases\\One\\EVIDENCE\\Collection";
const job = (job_id, status = "completed", input = evidence) => ({
  job_id,
  status,
  input,
});
const batch = (index, status) => job(batchJobId("a4c1-b2de", 2, index), status);
const html = {
  name: "investigation-report-20261219-143501.html",
  kind: "HTML report",
  bytes: 1024,
};
const ready = {
  caseOpen: true,
  validated: true,
  parsed: true,
  relationships: 1,
  reports: [html],
};

test("missing prerequisites override historical relationships and reports", () => {
  for (const key of ["caseOpen", "validated", "parsed"]) {
    const progress = workflowProgress({ ...ready, [key]: false });
    assert.equal(progress.jobs, false);
    assert.equal(progress.connections, false);
    assert.equal(progress.report, false);
  }
  const noEdges = workflowProgress({ ...ready, relationships: 0 });
  assert.equal(noEdges.jobs, true);
  assert.equal(noEdges.connections, false);
  assert.equal(noEdges.report, false);
});

test("only a generated investigation report completes the last stage", () => {
  const reports = [
    { ...html, name: "timeline.csv", kind: "Timeline CSV" },
    { ...html, name: "notes.html" },
    { ...html, bytes: 0 },
  ];
  assert.equal(workflowProgress({ ...ready, reports }).report, false);
  assert.equal(workflowProgress(ready).report, true);
  const second = { ...html, name: "investigation-report-20261219-143501-1.html" };
  assert.equal(workflowProgress({ ...ready, reports: [second] }).report, true);
});

test("partial and unsuccessful batches stay incomplete after reopening", () => {
  for (const status of [
    "failed",
    "cancelled",
    "interrupted",
    "normalization_failed",
    "running",
    "cancelling",
  ]) {
    const state = parserProgress([batch(1, status), batch(0)], evidence);
    assert.equal(state.complete, false);
    assert.equal(state.running, ["running", "cancelling"].includes(status));
  }
  assert.equal(parserProgress([batch(0)], evidence).complete, false);
  assert.equal(parserProgress([batch(0), batch(0)], evidence).complete, false);
  assert.equal(parserProgress([batch(1), batch(0)], evidence).complete, true);
});

test("keep completed jobs during a retry and when restoring the case elsewhere", () => {
  const jobs = [
    job("new", "failed"),
    job("old", "completed", evidence + "\\file.evtx"),
  ];
  const restored = "D:\\Restore\\One\\evidence\\collection";
  assert.equal(parserProgress(jobs, restored).complete, true);
  assert.equal(parserProgress(jobs, evidence.slice(0, -1)).complete, false);
  assert.equal(parserProgress(jobs, evidence + "-2").complete, false);
  assert.equal(
    parserProgress([job("new", "failed")], evidence).complete,
    false,
  );
});

test("reopen uses saved results even when the original collection is offline", () => {
  const results = restoredProgress([batch(1), batch(0)], 0, false);
  assert.equal(workflowProgress({ ...ready, ...results }).report, true);
  const legacy = restoredProgress([], 40, false);
  assert.equal(workflowProgress({ ...ready, ...legacy }).report, true);
  assert.equal(
    workflowProgress({ ...ready, ...legacy, relationships: 0 }).report,
    false,
  );
  assert.deepEqual(restoredProgress([], 0, true), {
    validated: true,
    parsed: false,
  });
  assert.deepEqual(restoredProgress([], 0, false), {
    validated: false,
    parsed: false,
  });
});

test("saved events cannot override failed, incomplete or unreadable job history", () => {
  for (const jobs of [
    [batch(0)],
    [batch(1, "failed"), batch(0)],
    [job("one", "cancelled")],
    null,
  ]) {
    const results = restoredProgress(jobs, 40, true);
    const reopened = workflowProgress({ ...ready, ...results });
    assert.equal(reopened.evidence, true);
    assert.equal(reopened.jobs, false);
    assert.equal(reopened.connections, false);
    assert.equal(reopened.report, false);
  }
});

test("reopen 494 completed jobs plus a failed Splunk input without rewriting history", () => {
  const jobs = Array.from({ length: 495 }, (_, i) => ({
    ...job(batchJobId("e814b4aa-bbf2-4341-8db3-983da033e96a", 495, i)),
    parser: "registry",
  }));
  const bad = jobs[120];
  bad.status = "failed";
  bad.input = evidence + "\\Volume-03\\Program Files\\SplunkUniversalForwarder\\etc\\passwd";
  bad.parser = "linux-system";
  const restored = "D:/Backup/Investigations/One/EVIDENCE/Collection";
  for (const system of ["Windows", "Mixed", "Unknown"]) {
    const progress = parserProgress(jobs, restored, system);
    assert.equal(progress.complete, true);
    assert.equal(progress.completed, 494);
    assert.equal(progress.expected, 495);
    assert.deepEqual(progress.excluded, [bad]);
    assert.deepEqual(progress.failed, []);
    assert.equal(restoredProgress(jobs, 100, true, restored, system).parsed, true);
  }
  assert.equal(bad.status, "failed");
  assert.equal(parserProgress(jobs.slice(1), restored, "Windows").complete, false);
  assert.equal(restoredProgress(jobs, 100, true, restored + "-2", "Windows").parsed, false);
  jobs[20].status = "failed";
  const progress = parserProgress(jobs, restored, "Windows");
  assert.equal(progress.complete, false);
  assert.deepEqual(progress.failed, [jobs[20]]);
  assert.equal(progress.message, "1 failed");
});

test("an OS mismatch cannot replace missing output, a cancelled job or a real Linux failure", () => {
  const linux = { ...batch(0, "failed"), parser: "linux-system", input: evidence + "\\etc\\group" };
  const jobs = [batch(1), linux];
  assert.equal(parserProgress(jobs, evidence, "Windows").complete, true);
  for (const os of ["Mixed", "Linux", "Unknown", undefined]) {
    assert.equal(parserProgress(jobs, evidence, os).complete, false);
  }
  for (const status of ["cancelled", "interrupted", "running", "normalization_failed"]) {
    assert.equal(parserProgress([batch(1), { ...linux, status }], evidence, "Windows").complete, false);
  }
  assert.equal(parserProgress([{ ...linux, job_id: batchJobId("a4c1", 1, 0) }], evidence, "Windows").complete, false);
});

test("retry replaces only the failed slot and keeps the audit records separate", () => {
  const bad = { ...batch(0, "failed"), parser: "evtx" };
  const jobs = [batch(1), bad];
  const again = { ...bad, job_id: retryJobId(bad.job_id) };
  assert.notEqual(bad.job_id, again.job_id);
  assert.deepEqual(parserProgress([again, ...jobs], evidence, "Windows").failed, [again]);
  assert.equal(parserProgress([job("manual"), ...jobs], evidence, "Windows").complete, false);
  const fixed = { ...again, job_id: retryJobId(again.job_id), status: "completed" };
  assert.match(fixed.job_id, /^batch-a4c1-b2de-2-0-retry-[a-f0-9]{8}$/);
  const history = [fixed, again, ...jobs];
  const result = parserProgress(history, evidence, "Windows");
  assert.equal(result.complete, true);
  assert.equal(result.completed, 2);
  assert.deepEqual(result.failed, []);
  assert.equal(restoredProgress(history, 80, true, evidence, "Windows").parsed, true);
  assert.equal(parserProgress([fixed, bad], evidence, "Windows").complete, false);
  assert.equal(parserProgress([{ ...fixed, input: evidence + "-2" }, ...jobs], evidence, "Windows").complete, false);
});

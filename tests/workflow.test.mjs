import assert from "node:assert/strict";
import { test } from "node:test";
import {
  batchJobId,
  parserProgress,
  restoredProgress,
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

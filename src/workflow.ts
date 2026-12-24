import { parserApplies } from "./artifacts.ts";

export type Stage = "case" | "evidence" | "jobs" | "connections" | "report";
export type View = Stage | "explorer" | "detections" | "image" | "scripts";

type Job = {
  job_id: string;
  parser?: string;
  status: string;
  input: string;
};

// The job records are durable and the runner accepts hyphenated IDs. Keep
// batch membership in those records, including the expected size if interrupted.
export function batchJobId(batch: string, size: number, index: number) {
  return `batch-${batch}-${size}-${index}`;
}

export function evidenceKey(path: string) {
  const normalized = path
    .trim()
    .replaceAll("/", "\\")
    .replace(/\\+$/, "")
    .toLowerCase();
  // A restored backup can have a different absolute case directory.
  const offset = normalized.search(/\\evidence(?:\\|$)/);
  return offset >= 0 ? normalized.slice(offset) : normalized;
}

const batchPattern = /^batch-([a-f0-9-]+)-(\d+)-(\d+)(?:-retry-[0-9a-f]+)?$/i;

// Keep the original audit entry and attach a retry to the same batch slot.
export function retryJobId(id: string) {
  const slot = id.replace(/-retry-[0-9a-f]+$/i, "");
  return slot + "-retry-" + crypto.randomUUID().slice(0, 8);
}

export function parserProgress<T extends Job>(jobs: T[], evidencePath?: string, system?: string) {
  const root =
    evidencePath === undefined ? undefined : evidenceKey(evidencePath);
  const batches = new Map<string, { size: number; slots: Map<number, T> }>();
  let complete = false;
  let standalone = false;
  let running = false;
  let latest: string | undefined;

  // list_parser_jobs returns newest first. An unsuccessful retry does not
  // invalidate a previously completed run on the same evidence.
  for (const job of jobs) {
    const input = evidenceKey(job.input);
    if (root !== undefined && input !== root && !input.startsWith(root + "\\"))
      continue;
    latest ??= job.status;
    if (job.status === "running" || job.status === "cancelling") running = true;
    const match = batchPattern.exec(job.job_id);
    if (!match) {
      if (job.status === "completed" && !job.job_id.startsWith("batch-")) standalone = true;
      continue;
    }
    const [, id, size, index] = match;
    const key = id + "/" + size;
    const batch = batches.get(key) ?? { size: Number(size), slots: new Map<number, T>() };
    const slot = Number(index);
    if (slot >= batch.size || !Number.isSafeInteger(batch.size)) continue;
    if (!batch.slots.has(slot) || job.status === "completed") batch.slots.set(slot, job);
    batches.set(key, batch);
  }
  const excluded: T[] = [];
  const failed: T[] = [];
  let completed = 0;
  let expected = 0;
  for (const { size, slots } of batches.values()) {
    const current = expected === 0;
    if (current) expected = size;
    let successes = 0;
    let outside = 0;
    for (const job of slots.values()) {
      if (job.status === "completed") {
        successes++;
      } else if (job.status === "failed" && job.parser && !parserApplies(job.parser, job.input, system)) {
        outside++;
        if (current) excluded.push(job);
      } else if (current && (["failed", "normalization_failed"].includes(job.status) ||
                 (job.job_id.includes("-retry-") && ["cancelled", "interrupted"].includes(job.status)))) {
        failed.push(job);
      }
    }
    if (current) completed = successes;
    // Every slot must be accounted for. A missing, interrupted, or cancelled
    // job never counts, and an entirely excluded batch has no successful run.
    if (successes > 0 && successes + outside === size) complete = true;
  }
  // A manual parse is sufficient on its own. It cannot repair a failed
  // batch slot with the result of an unrelated file.
  if (batches.size === 0) complete = standalone;
  const message =
    !latest || complete || running
      ? undefined
      : failed.length
        ? `${failed.length} failed`
        : latest === "cancelled"
          ? "Cancelled"
          : latest === "interrupted"
            ? "Interrupted"
            : latest === "completed"
              ? "Incomplete batch"
              : "Failed";
  return { complete, running, message, failed, excluded, completed, expected };
}

// Saved jobs belong to the case, even if the original collection has moved.
// Only fall back to normalized records for older cases with no job history.
export function restoredProgress(
  jobs: Job[] | null,
  events: number,
  savedEvidence: boolean,
  evidencePath?: string,
  system?: string,
) {
  const parsed =
    jobs !== null && (jobs.length ? parserProgress(jobs, evidencePath, system).complete : events > 0);
  return {
    validated: savedEvidence || !!jobs?.length || parsed,
    parsed,
  };
}

export function workflowProgress(input: {
  caseOpen: boolean;
  validated: boolean;
  parsed: boolean;
  relationships: number;
  reports: { kind: string; name: string; bytes: number }[];
}): Record<Stage, boolean> {
  const evidence = input.caseOpen && input.validated;
  const jobs = evidence && input.parsed;
  const connections = jobs && input.relationships > 0;
  return {
    case: input.caseOpen,
    evidence,
    jobs,
    connections,
    report:
      connections &&
      input.reports.some(
        (report) =>
          report.kind === "HTML report" &&
          report.bytes > 0 &&
          /^investigation-report-\d{8}-\d{6}(?:-\d+)?\.html$/i.test(report.name),
      ),
  };
}

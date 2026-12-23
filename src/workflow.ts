export type Stage = "case" | "evidence" | "jobs" | "connections" | "report";
export type View = Stage | "explorer" | "detections" | "image";

type Job = {
  job_id: string;
  status: string;
  input: string;
};

// The job records are durable and the runner accepts hyphenated IDs. Keep
// batch membership in those records, including the expected size if interrupted.
export function batchJobId(batch: string, size: number, index: number) {
  return `batch-${batch}-${size}-${index}`;
}

function evidenceKey(path: string) {
  const normalized = path
    .trim()
    .replaceAll("/", "\\")
    .replace(/\\+$/, "")
    .toLowerCase();
  // A restored backup can have a different absolute case directory.
  const offset = normalized.search(/\\evidence(?:\\|$)/);
  return offset >= 0 ? normalized.slice(offset) : normalized;
}

export function parserProgress(jobs: Job[], evidencePath?: string) {
  const root =
    evidencePath === undefined ? undefined : evidenceKey(evidencePath);
  const batches = new Map<string, Set<number>>();
  let complete = false;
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
    if (job.status !== "completed") continue;
    const match = /^batch-([a-f0-9-]+)-(\d+)-(\d+)$/i.exec(job.job_id);
    if (!match) {
      complete = true;
      continue;
    }
    const [, id, size, index] = match;
    const completed = batches.get(id) ?? new Set<number>();
    if (Number(index) < Number(size)) completed.add(Number(index));
    batches.set(id, completed);
    if (completed.size === Number(size)) complete = true;
  }
  const message =
    !latest || complete || running
      ? undefined
      : latest === "cancelled"
        ? "Cancelled"
        : latest === "interrupted"
          ? "Interrupted"
          : latest === "completed"
            ? "Incomplete batch"
            : "Failed";
  return { complete, running, message };
}

// Saved jobs belong to the case, even if the original collection has moved.
// Only fall back to normalized records for older cases with no job history.
export function restoredProgress(
  jobs: Job[] | null,
  events: number,
  savedEvidence: boolean,
) {
  const parsed =
    jobs !== null && (jobs.length ? parserProgress(jobs).complete : events > 0);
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

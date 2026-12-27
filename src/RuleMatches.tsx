import { Fragment, useEffect, useLayoutEffect, useRef, useState, type MutableRefObject } from "react";
import { invoke } from "@tauri-apps/api/core";
import { MatchedSource } from "./MatchDetails";
import { OptionSwitch } from "./Feedback";
import { UtcText } from "./UtcTime";
import {
  ArrowRight,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronUp,
  Eye,
  FolderOpen,
  FolderSearch,
  HardDrive,
  Link2,
  LoaderCircle,
  Monitor,
  Plus,
  Radar,
  ScanLine,
  Search,
  X,
} from "lucide-react";

type RuleFolder = {
  name: string;
  files: number;
  yara_rules: number;
  matches: number;
  excluded: string[];
  layers: string[];
  issue_count: number;
  issues: string[];
};

type DetectionStatus = {
  folders: RuleFolder[];
  rules_directory: string;
  sigma_rules: number;
  sigma_compatible: number;
  hayabusa_rules: number;
  chainsaw_rules: number;
  correlation_rules: number;
  yara_rules: number;
  sigma_release: string;
  yara_release: string;
  hayabusa_release: string;
  chainsaw_release: string;
  yara_x_version: string;
  hayabusa_version: string;
  chainsaw_version: string;
  file_ready: boolean;
  event_ready: boolean;
  artifact_ready: boolean;
  ready: boolean;
};

export type DetectionLead = {
  review: string;
  id: number;
  from_folder: boolean;
  engine: string;
  rule_id: string;
  title: string;
  severity: string;
  target: string;
  source: string;
  supporting_events: number;
  kev?: string[];
};

export type LeadCounts = { total: number; levels: Record<string, number> };
export type LeadFilter = {
  search: string;
  severity: string;
  page: number;
  review?: string;
  source?: string;
  engine?: string;
  top?: number;
  inspectedId?: number;
};
type LeadPage = {
  engines: string[];
  sources: string[];
  counts: LeadCounts;
  total: number;
  page: number;
  page_size: number;
  rows: DetectionLead[];
};
type ReviewProps = Pick<Props, "onFinding" | "busy"> & {
  onReview: (id: number, status: string) => void;
  lead: DetectionLead;
};

function LeadReview({ lead, onFinding, onReview, busy }: ReviewProps) {
  return (
    <div className="review">
      <select
        disabled={busy}
        value={lead.review}
        aria-label={"Review " + lead.title}
        onChange={(event) => onReview(lead.id, event.target.value)}
      >
        <option>Unreviewed</option>
        <option>Reviewed</option>
        <option>False positive</option>
      </select>
      <button disabled={busy} onClick={() => onFinding(lead)}>
        <Plus size={14} aria-hidden="true" /> Add to finding
      </button>
    </div>
  );
}

function LeadRow({
  lead,
  onEvents,
  onInspect,
  selected,
  split,
  ...review
}: ReviewProps & Pick<Props, "onEvents"> & {
  onInspect: () => void;
  selected: boolean;
  split: boolean;
}) {
  const label = selected ? "Close match details" : "Inspect match";
  return (
    <article
      className={`lead-row lead-${lead.severity.toLowerCase()}${selected ? " selected" : ""}`}
      onClick={(event) => {
        if ((event.target as Element).closest("button, select, option")) return;
        const selection = window.getSelection();
        if (selection && !selection.isCollapsed && selection.containsNode(event.currentTarget, true)) return;
        event.currentTarget.querySelector<HTMLButtonElement>(".lead-inspect")?.focus({ preventScroll: true });
        onInspect();
      }}
    >
      <div className="lead-severity-rail">
        <span>{lead.severity}</span>
      </div>
      <div className="lead-body">
        <div className="lead-titleline">
          <strong title={lead.title}>{lead.title}</strong>
          <span className="lead-engine" title={lead.engine}>{lead.engine}</span>
          <button
            className="lead-inspect"
            aria-label={label + " · " + lead.title}
            title={label}
            aria-expanded={selected}
            aria-controls={selected ? "lead-inspector" : undefined}
            onClick={onInspect}
          >
            <Eye size={18} strokeWidth={1.8} aria-hidden="true" />
          </button>
        </div>
        <code className="lead-target" title={lead.target}>
          {selected && lead.target.length < 4096
            ? lead.target.split(/(?<=[\\/])/).map((segment, index) => (
                <Fragment key={index}><UtcText text={segment} /><wbr /></Fragment>
              ))
            : <UtcText text={lead.target} />}
        </code>
        <div className="lead-meta">
          {lead.kev?.map((id) => (
            <span
              className="kev-badge"
              key={id}
              title="Rule references a vulnerability in CISA’s Known Exploited Vulnerabilities catalog. Review the evidence to confirm exploitation."
            >
              CISA KEV · {id}
            </span>
          ))}
          <span>
            Rule <b>{lead.rule_id}</b>
          </span>
          {lead.from_folder ? (
            <span className="lead-folders">
              {lead.source.split(" | ").map((name) => (
                <span className="lead-folder" key={name} title={name}>
                  <FolderOpen size={12} aria-hidden="true" />
                  {name}
                </span>
              ))}
            </span>
          ) : !split && (
            <span>{lead.source}</span>
          )}
          {lead.supporting_events > 0 && (
            <button className="link-events" onClick={() => onEvents(lead)}>
              <Link2 size={14} aria-hidden="true" />
              {lead.supporting_events.toLocaleString()} linked event
              {lead.supporting_events === 1 ? "" : "s"}
            </button>
          )}
          {!split && <LeadReview lead={lead} {...review} />}
        </div>
      </div>
    </article>
  );
}

// Opening the view twice during a slow rules-directory check shares one check.
// A later visit can still detect engines that were installed or removed.
let checking: Promise<DetectionStatus> | undefined;
function checkEngines() {
  return (checking ??= invoke<DetectionStatus>("detection_status").finally(() => {
    checking = undefined;
  }));
}

export type EvidenceProfile = {
  checked: boolean;
  system: "Windows" | "Linux" | "macOS" | "Mixed" | "Unknown";
  full_yara_reason: string | null;
  evtx: number;
  evt: number;
  mft: number;
  unreadable: number;
};

export type ScanScope = {
  folders: RuleFolder[];
  profile: EvidenceProfile;
  yara: { excluded: number; excluded_rules: string[]; reason: string };
  layers_run: string[];
  yara_new_leads: number;
  hayabusa_new_leads: number;
  chainsaw_new_leads: number;
  correlation_new_leads: number;
  skipped: string[];
};

const layers = ["YARA-X", "Hayabusa", "Chainsaw", "VampHunt"];
type Props = {
  scanSteps: string[];
  onEvents: (lead: DetectionLead) => void;
  onFinding: (lead: DetectionLead) => void;
  casePath: string;
  lastFilter: MutableRefObject<LeadFilter | null>;
  evidencePath: string;
  unavailable: boolean;
  refreshNeeded: boolean;
  onEvidence: () => void;
  busy: boolean;
  scanError: string;
  scanStage: string;
  previewing: boolean;
  onPreview: () => void;
  profile?: EvidenceProfile;
  lastScan?: ScanScope;
  deferred: number;
  includeDisk: boolean;
  setIncludeDisk: (value: boolean) => void;
  allYara: boolean;
  onAllYara: (enabled: boolean) => void;
  revision: number;
  onScan: () => void;
};

export function RuleMatches({
  onEvents,
  onFinding,
  scanSteps,
  casePath,
  lastFilter,
  evidencePath,
  unavailable,
  refreshNeeded,
  onEvidence,
  busy,
  scanError,
  scanStage,
  previewing,
  onPreview,
  profile,
  lastScan,
  deferred,
  includeDisk,
  setIncludeDisk,
  allYara,
  onAllYara,
  revision,
  onScan,
}: Props) {
  const [detectionStatus, setStatus] = useState<DetectionStatus>();
  const [engineError, setEngineError] = useState("");
  const [folderError, setFolderError] = useState("");
  const [hideHint, setHideHint] = useState(false);
  const [check, setCheck] = useState(0);
  const [search, setSearch] = useState(() => lastFilter.current?.search ?? "");
  const [severity, setSeverity] = useState(() => lastFilter.current?.severity ?? "All");
  const [page, setPage] = useState(() => lastFilter.current?.page ?? 0);
  const [result, setResult] = useState<LeadPage>();
  const [inspectedId, setInspectedId] = useState(lastFilter.current?.inspectedId);
  const [engine, setEngine] = useState(lastFilter.current?.engine ?? "");
  const [source, setSource] = useState(lastFilter.current?.source ?? "");
  const [review, setReview] = useState(lastFilter.current?.review ?? "");
  const [reviewing, setReviewing] = useState(false);
  async function onReview(leadId: number, status: string) {
    setReviewing(true);
    try {
      await invoke("review_lead", { casePath, leadId, status });
      setRetry((n) => n + 1);
    } catch (e) {
      setError(String(e));
    } finally {
      setReviewing(false);
    }
  }
  const [retry, setRetry] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const list = useRef<HTMLElement>(null);
  const inspector = useRef<HTMLElement>(null);
  const inspectedIndex = result?.rows.findIndex((row) => row.id === inspectedId) ?? -1;
  const inspected = !error ? result?.rows[inspectedIndex] : undefined;

  function inspect(id?: number) {
    if (lastFilter.current) lastFilter.current.inspectedId = id;
    setInspectedId(id);
  }

  function stepMatch(direction: number) {
    const next = result?.rows[inspectedIndex + direction];
    if (!next || loading) return;
    inspect(next.id);
  }

  useLayoutEffect(() => {
    const panel = inspector.current;
    if (!panel) return;
    const reveal = () => {
      panel.scrollIntoView({ block: "nearest" });
      list.current?.querySelector(".selected")?.scrollIntoView({ block: "nearest" });
    };
    reveal();
    window.addEventListener("resize", reveal);
    return () => window.removeEventListener("resize", reveal);
  }, [inspected?.id]);

  function closeInspector() {
    const trigger = list.current?.querySelector<HTMLButtonElement>(".selected .lead-inspect");
    inspect();
    requestAnimationFrame(() => {
      trigger?.focus({ preventScroll: true });
      trigger?.closest(".lead-row")?.scrollIntoView({ block: "nearest" });
    });
  }

  useEffect(() => {
    let stale = false;
    setEngineError("");
    setStatus(undefined);
    checkEngines()
      .then((status) => {
        if (!stale) setStatus(status);
      })
      .catch((reason) => {
        if (!stale) setEngineError(String(reason));
      });
    return () => {
      stale = true;
    };
  }, [check, revision]);

  useEffect(() => {
    let stale = false;
    let pending = false;
    const requestId = crypto.randomUUID();
    const previous = lastFilter.current;
    const top =
      previous &&
      previous.search === search &&
      previous.severity === severity &&
      previous.page === page &&
      previous.engine === engine &&
      previous.source === source &&
      previous.review === review
        ? (previous.top ?? 0)
        : 0;
    lastFilter.current = { search, severity, page, engine, source, review, top, inspectedId: previous?.inspectedId };
    setLoading(true);
    setError("");
    const timer = window.setTimeout(
      async () => {
        pending = true;
        try {
          const data = await invoke<LeadPage>("detection_page", {
            casePath,
            requestId,
            filter: { search, severity, page, engine, source, review },
          });
          if (stale) return;
          const selected = lastFilter.current?.inspectedId;
          if (selected !== undefined && !data.rows.some((lead) => lead.id === selected)) inspect();
          setResult(data);
          requestAnimationFrame(() => {
            if (!stale && list.current) list.current.scrollTop = top;
          });
        } catch (reason) {
          if (!stale) setError(String(reason));
        } finally {
          pending = false;
          if (!stale) setLoading(false);
        }
      },
      search && !page ? 200 : 0,
    );
    return () => {
      stale = true;
      window.clearTimeout(timer);
      if (pending) void invoke("cancel_detection_search", { requestId }).catch(() => {});
    };
  }, [casePath, revision, search, severity, page, retry, lastFilter, engine, source, review]);

  const counts = result?.counts;
  const folders = detectionStatus?.folders ?? [];
  const issues = lastScan?.folders?.reduce((n, f) => n + f.issue_count, 0) ?? 0;
  const ready =
    detectionStatus?.ready ||
    (detectionStatus?.file_ready &&
      profile &&
      (!profile.evtx || detectionStatus.event_ready) &&
      (!(profile.evtx || profile.evt || profile.mft) || detectionStatus.artifact_ready));
  const system = profile?.system;
  const scopeText = allYara
    ? "Includes rules for every operating system."
    : !system
      ? "The scan checks the OS first."
      : system === "Mixed" || system === "Unknown" || profile?.full_yara_reason
        ? "All YARA rules apply. " +
          (profile?.full_yara_reason || (system === "Mixed" ? "Multiple systems detected" : "OS unknown")) +
          "."
        : `Uses ${system} and general rules.`;
  const blocked = busy && !scanStage && !previewing;
  const start = result ? result.page * result.page_size : 0;
  const end = start + (result?.rows.length ?? 0);
  return (
    <section className="detection-console">
      <div className="detection-statusbar">
        <div className="engine-state">
          <i className={ready ? "ready" : detectionStatus || engineError ? "offline" : ""} />
          <div>
            <strong>
              {!detectionStatus && !engineError
                ? "Checking detection engines…"
                : ready
                  ? detectionStatus?.ready
                    ? "Detection engines ready"
                    : "Required engines ready"
                  : "Rule engines unavailable"}
            </strong>
            {(engineError || detectionStatus?.ready === false) && (
              <button className="retry-engines" onClick={() => setCheck(check + 1)}>
                Recheck
              </button>
            )}
            <span>
              {engineError ||
                (detectionStatus && !detectionStatus.ready
                  ? `Unavailable · ${[!detectionStatus.file_ready && "YARA-X", !detectionStatus.event_ready && "Hayabusa", !detectionStatus.artifact_ready && "Chainsaw"].filter(Boolean).join(", ")}`
                  : "YARA · Hayabusa / Sigma · Chainsaw · VampHunt correlation")}
            </span>
          </div>
        </div>
        <div className="detection-metrics">
          <span>
            <small title="Built-in YARA Forge Core rules">CORE RULES</small>
            <b>{detectionStatus?.yara_rules.toLocaleString() ?? "—"}</b>
          </span>
          <span>
            <small>EVENT RULES</small>
            <b>
              {detectionStatus
                ? (detectionStatus.sigma_rules + detectionStatus.hayabusa_rules).toLocaleString()
                : "—"}
            </b>
          </span>
          <span>
            <small>ARTIFACT RULES</small>
            <b>
              {detectionStatus
                ? (detectionStatus.chainsaw_rules + detectionStatus.correlation_rules).toLocaleString()
                : "—"}
            </b>
          </span>
          <span>
            <small>SAVED LEADS</small>
            <b>{counts?.total.toLocaleString() ?? "—"}</b>
          </span>
        </div>
      </div>

      <div className="scan-command">
        {!evidencePath ? (
          <div className="scan-setup">
            <FolderSearch size={21} aria-hidden="true" />
            <div role="status">
              <strong>
                {unavailable
                  ? "Evidence folder unavailable"
                  : refreshNeeded
                    ? "Confirm the evidence folder"
                    : "Set up evidence first"}
              </strong>
              <p>
                {unavailable
                  ? "Reconnect the drive and refresh the inventory, or choose another folder in Evidence."
                  : refreshNeeded
                    ? "In Evidence, check the folder and select Refresh inventory before scanning."
                    : "Choose a folder in Evidence and select Import and discover before running rules."}
              </p>
            </div>
            <button type="button" className="scan-action" onClick={onEvidence}>
              Go to Evidence <ArrowRight size={15} aria-hidden="true" />
            </button>
          </div>
        ) : (
          <div className="scan-scope">
            <div className="scan-system">
              <Monitor size={19} strokeWidth={1.7} aria-hidden="true" />
              <div className="scan-os" role="status">
                <span>Evidence OS</span>
                <strong>{previewing ? "Checking…" : (system ?? "Not checked")}</strong>
              </div>
              <button
                type="button"
                className="check-system"
                disabled={busy}
                onClick={onPreview}
                title="Identify the operating system without running rules"
              >
                {previewing ? (
                  <LoaderCircle className="scan-spinner" size={15} aria-hidden="true" />
                ) : (
                  <ScanLine size={15} aria-hidden="true" />
                )}
                Check OS
              </button>
            </div>
            <div className="scan-yara">
              <div className="scope-options" role="group" aria-label="YARA rule selection">
                <button disabled={!!scanStage} aria-pressed={!allYara} onClick={() => onAllYara(false)}>
                  Auto
                </button>
                <button disabled={!!scanStage} aria-pressed={allYara} onClick={() => onAllYara(true)}>
                  All YARA rules
                </button>
              </div>
              <span role="status" className="scope-hint">
                {scanStage
                  ? scanStage + "…"
                  : blocked
                    ? "Wait for the current task to finish."
                    : previewing
                      ? "Reading file headers. No rules will run."
                      : scopeText}
              </span>
            </div>
            <div className="scan-launch">
              <button
                className="scan-action"
                type="button"
                disabled={busy || !ready}
                onClick={onScan}
                aria-describedby="analyze-hint"
                onPointerEnter={() => setHideHint(false)}
                onFocus={() => setHideHint(false)}
                onKeyDown={(event) => {
                  if (event.key === "Escape") setHideHint(true);
                }}
              >
                {scanStage ? (
                  <LoaderCircle className="scan-spinner" size={16} aria-hidden="true" />
                ) : (
                  <Radar size={16} aria-hidden="true" />
                )}
                {scanStage ? "Scanning…" : "Analyze evidence"}
              </button>
              <div className="scan-tooltip" role="tooltip" id="analyze-hint" hidden={hideHint}>
                Scan the folder selected in Evidence
                <span>{evidencePath}</span>
              </div>
            </div>
          </div>
        )}
        {deferred > 0 && evidencePath && (
          <OptionSwitch
            icon={HardDrive}
            label="Also scan the original disk"
            disabled={busy}
            checked={includeDisk}
            onChange={setIncludeDisk}
          >
            YARA-X will check {deferred.toLocaleString()} {deferred === 1 ? "file" : "files"} left on the
            image. Temporary copies are removed after each batch.
          </OptionSwitch>
        )}
        {scanError && evidencePath && (
          <div className="scan-error" role="alert">
            <span>{scanError}</span>
            <button className="check-system" onClick={onEvidence}>
              Go to Evidence
            </button>
          </div>
        )}
        <div className="scan-details">
          {detectionStatus && (
            <details className="rule-folders">
              <summary>
                <FolderOpen size={14} aria-hidden="true" />
                Rule folders
                <span>{folders.length || "Add local rules"}</span>
                {folders.length > 0 && <span>{folders.map((f) => f.name).join(" · ")}</span>}
              </summary>
              <div className="folder-help">
                <code>{detectionStatus.rules_directory}</code>
                <section>
                  <button
                    type="button"
                    onClick={() => {
                      setFolderError("");
                      void invoke("open_rule_directory").catch((e) => setFolderError(String(e)));
                    }}
                  >
                    Open rules folder
                  </button>
                  <button type="button" disabled={!!scanStage} onClick={() => setCheck(check + 1)}>
                    Refresh folders
                  </button>
                </section>
                {folderError && (
                  <span role="alert" className="folder-warning">
                    {folderError}
                  </span>
                )}
                <span>
                  Add a folder such as ELK-Yara here. Each scan checks its subfolders and labels matches with
                  the top folder name.
                </span>
                {folders.map((f) => (
                  <div key={f.name}>
                    {f.name} · {f.files.toLocaleString()} {f.files === 1 ? "file" : "files"}
                  </div>
                ))}
              </div>
            </details>
          )}
          {(scanStage || (scanError && scanSteps.length > 0)) && (
            <div className="layer-track" role="status">
              {layers.map((name, i) => {
                const where = scanSteps.map((stage) => stage.includes(name)).lastIndexOf(true);
                const later = scanSteps.some(
                  (stage) =>
                    layers.slice(i + 1).some((layer) => stage.includes(layer)) ||
                    stage === "Saving scan summary",
                );
                const state =
                  where < 0
                    ? later
                      ? "Skipped"
                      : scanStage
                        ? "Waiting"
                        : "Not run"
                    : where < scanSteps.length - 1
                      ? "Done"
                      : scanStage
                        ? "Running"
                        : "Failed";
                return (
                  <span key={name} data-state={state}>
                    {name} · {state}
                  </span>
                );
              })}
            </div>
          )}
          {lastScan && !scanStage && !scanError && (
            <details className="scope-report">
              <summary>
                Last scan · {lastScan.layers_run.length}{" "}
                {lastScan.layers_run.length === 1 ? "layer" : "layers"} ·{" "}
                {lastScan.yara.excluded ? `${lastScan.yara.excluded} YARA rules excluded` : "Full YARA pack"}
                {issues > 0 && (
                  <span className="folder-warning">
                    {" "}
                    · {issues} rule {issues === 1 ? "issue" : "issues"}
                  </span>
                )}
              </summary>
              <p>
                {lastScan.profile.system} · {lastScan.yara.reason}. {lastScan.layers_run.join(" · ")}
              </p>
              <div className="layer-track">
                {layers.map((name, i) => (
                  <span key={name}>
                    {name} ·{" "}
                    {lastScan.layers_run.some((s) => s.includes(name))
                      ? [
                          lastScan.yara_new_leads,
                          lastScan.hayabusa_new_leads,
                          lastScan.chainsaw_new_leads,
                          lastScan.correlation_new_leads,
                        ][i]?.toLocaleString() + " new"
                      : "Skipped"}
                  </span>
                ))}
              </div>
              {lastScan.skipped.map((reason) => (
                <div key={reason}>{reason}</div>
              ))}
              {lastScan.folders?.map((folder) => (
                <div key={folder.name} className="folder-result">
                  <strong>{folder.name}</strong>
                  {" · "}
                  {folder.layers.join(", ") || "No applicable rules"}
                  {folder.layers.includes("YARA-X") &&
                    ` · ${folder.yara_rules.toLocaleString()} YARA ${folder.yara_rules === 1 ? "rule" : "rules"} selected · ${folder.matches.toLocaleString()} ${folder.matches === 1 ? "match" : "matches"}`}
                  {folder.issues.map((issue, i) => (
                    <div key={i} className="folder-warning">
                      {issue}
                    </div>
                  ))}
                  {folder.issue_count > folder.issues.length && (
                    <div>
                      Showing {folder.issues.length} of {folder.issue_count} issues
                    </div>
                  )}
                </div>
              ))}
              {lastScan.yara.excluded > 0 && (
                <details className="excluded-rules">
                  <summary>View excluded rule IDs</summary>
                  <code>{lastScan.yara.excluded_rules.join("\n")}</code>
                </details>
              )}
            </details>
          )}
        </div>
      </div>
      <div className="lead-workbench">
        <div className="lead-toolbar">
          <div>
            <strong>Rule matches</strong>
            <span>Confirm the source evidence before creating a finding.</span>
          </div>
          <div className="lead-search">
            <Search size={14} />
            <input
              type="search"
              aria-label="Search rule matches"
              placeholder="Search rule, folder, engine, target…"
              value={search}
              onChange={(event) => {
                setSearch(event.target.value);
                setPage(0);
              }}
            />
          </div>
        </div>
        <div className="lead-filters">
          <select
            aria-label="Filter by engine"
            value={engine}
            onChange={(e) => {
              setEngine(e.target.value);
              setPage(0);
            }}
          >
            <option value="">All engines</option>
            {result?.engines?.map((name) => (
              <option key={name}>{name}</option>
            ))}
          </select>
          <select
            aria-label="Filter by source"
            value={source}
            onChange={(e) => {
              setSource(e.target.value);
              setPage(0);
            }}
          >
            <option value="">All sources</option>
            {result?.sources?.map((name) => (
              <option key={name}>{name}</option>
            ))}
          </select>
          <select
            aria-label="Filter by review"
            value={review}
            onChange={(e) => {
              setReview(e.target.value);
              setPage(0);
            }}
          >
            <option value="">All reviews</option>
            <option>Unreviewed</option>
            <option>Reviewed</option>
            <option>False positive</option>
          </select>
          {(engine || review || source) && (
            <button
              onClick={() => {
                setSource("");
                setEngine("");
                setReview("");
                setPage(0);
              }}
            >
              Clear
            </button>
          )}
        </div>
        <div className="severity-tabs">
          {[
            "All",
            "Critical",
            "High",
            "Medium",
            "Low",
            ...(counts?.levels.Unknown || severity === "Unknown" ? ["Unknown"] : []),
          ].map((level) => (
            <button
              key={level}
              className={severity === level ? "active" : ""}
              aria-pressed={severity === level}
              onClick={() => {
                setSeverity(level);
                setPage(0);
              }}
            >
              {level}
              <span>
                {counts
                  ? (level === "All" ? counts.total : (counts.levels[level] ?? 0)).toLocaleString()
                  : "—"}
              </span>
            </button>
          ))}
        </div>
        <div className="lead-pages">
          {loading ? (
            <div className="load-status" role="status">
              <LoaderCircle size={14} />
              Loading matches…
            </div>
          ) : error ? (
            <div className="load-status" role="alert">
              {error}
              <button onClick={() => setRetry(retry + 1)}>Retry</button>
            </div>
          ) : (
            result && (
              <span role="status">
                {result.total > 0 ? `${(start + 1).toLocaleString()}–${end.toLocaleString()} of ` : ""}
                {result.total.toLocaleString()} {result.total === 1 ? "match" : "matches"}
              </span>
            )
          )}
          <button disabled={loading || !!error || !result?.page} onClick={() => setPage(result!.page - 1)}>
            <ChevronLeft size={14} />
            Previous
          </button>
          <button
            disabled={loading || !!error || !result || end >= result.total}
            onClick={() => setPage(result!.page + 1)}
          >
            Next
            <ChevronRight size={14} />
          </button>
        </div>
        <div
          className={`lead-results${inspected ? " split" : ""}`}
          onKeyDown={(event) => {
            if (!inspected || event.defaultPrevented || event.target instanceof HTMLSelectElement) return;
            if (event.key === "Escape") closeInspector();
            if (event.altKey || event.ctrlKey || event.shiftKey || event.metaKey) return;
            if ((event.target as Element).closest(".lead-inspect, .lead-step") &&
                (event.key === "ArrowUp" || event.key === "ArrowDown")) {
              event.preventDefault();
              stepMatch(event.key === "ArrowUp" ? -1 : 1);
              if ((event.target as Element).closest(".lead-inspect")) {
                requestAnimationFrame(() => list.current?.querySelector<HTMLButtonElement>(".selected .lead-inspect")?.focus());
              }
            }
          }}
        >
          <section
            className="lead-list-modern"
            ref={list}
            aria-busy={loading}
            onScroll={(e) => {
              if (lastFilter.current && !loading) lastFilter.current.top = e.currentTarget.scrollTop;
            }}
          >
            {!error && result?.rows.map((lead) => (
              <LeadRow
                key={lead.id}
                lead={lead}
                selected={inspected?.id === lead.id}
                split={!!inspected}
                onInspect={() => inspected?.id === lead.id ? closeInspector() : inspect(lead.id)}
                busy={busy || reviewing || loading}
                onEvents={onEvents}
                onFinding={onFinding}
                onReview={onReview}
              />
            ))}
            {!error && !loading && !result?.rows.length && (
              <p className="empty-state">
                {counts?.total ? "No matches for these filters." : "No saved rule matches."}
              </p>
            )}
          </section>
          {inspected && result && (
            <section className="lead-source" id="lead-inspector" aria-label="Match details" ref={inspector}>
              <div className="lead-inspector-nav">
                <span aria-live="polite">Match {(start + inspectedIndex + 1).toLocaleString()} of {result.total.toLocaleString()}</span>
                <button className="lead-step" title="Previous match on this page" aria-label="Previous match"
                  disabled={loading || inspectedIndex === 0} onClick={() => stepMatch(-1)}>
                  <ChevronUp size={16} />
                </button>
                <button className="lead-step" title="Next match on this page" aria-label="Next match"
                  disabled={loading || inspectedIndex === result.rows.length - 1} onClick={() => stepMatch(1)}>
                  <ChevronDown size={16} />
                </button>
                <button title="Close details (Esc)" aria-label="Close match details" onClick={closeInspector}>
                  <X size={16} />
                </button>
              </div>
              <div className="lead-inspector-content" key={inspected.id}>
                <div className="lead-inspector-heading">
                  <strong>{inspected.title}</strong>
                  <code>{inspected.rule_id} · {inspected.source}</code>
                  <LeadReview lead={inspected} busy={busy || reviewing || loading} onFinding={onFinding} onReview={onReview} />
                </div>
                <MatchedSource casePath={casePath} id={inspected.id} />
              </div>
            </section>
          )}
        </div>
      </div>
    </section>
  );
}

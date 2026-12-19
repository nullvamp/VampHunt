import {
  memo,
  useEffect,
  useRef,
  useState,
  type MutableRefObject,
} from "react";
import { invoke } from "@tauri-apps/api/core";
import { UtcText } from "./UtcTime";
import {
  ArrowRight,
  ChevronLeft,
  ChevronRight,
  FolderOpen,
  FolderSearch,
  LoaderCircle,
  Monitor,
  Radar,
  ScanLine,
  Search,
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

type DetectionLead = {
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
export type LeadFilter = { search: string; severity: string; page: number };
type LeadPage = {
  counts: LeadCounts;
  total: number;
  page: number;
  page_size: number;
  rows: DetectionLead[];
};
type SourcePart = { text: string; more: boolean };

function MatchedSource({ casePath, id }: { casePath: string; id: number }) {
  const [part, setPart] = useState(0);
  const [source, setSource] = useState<SourcePart>();
  const [originalTimes, setOriginalTimes] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    let stale = false;
    setSource(undefined);
    setError("");
    invoke<SourcePart>("detection_source", { casePath, leadId: id, part })
      .then((value) => {
        if (!stale) setSource(value);
      })
      .catch((reason) => {
        if (!stale) setError(String(reason));
      });
    return () => {
      stale = true;
    };
  }, [casePath, id, part]);

  return (
    <>
      {(part > 0 || source?.more) && (
        <div className="lead-pages">
          <button disabled={!part} onClick={() => setPart(part - 1)}>
            Previous part
          </button>
          Part {part + 1}
          <button disabled={!source?.more} onClick={() => setPart(part + 1)}>
            Next part
          </button>
        </div>
      )}
      {error ? (
        <p className="load-status" role="alert">
          {error}
        </p>
      ) : source ? (
        <>
          <button
            className="source-time-toggle"
            aria-pressed={originalTimes}
            onClick={() => setOriginalTimes(!originalTimes)}
          >
            Original times
          </button>
          <pre key={part}>{originalTimes ? source.text : <UtcText text={source.text} />}</pre>
        </>
      ) : (
        <span className="load-status" role="status">
          Loading source…
        </span>
      )}
    </>
  );
}

const LeadRow = memo(function LeadRow({
  casePath,
  lead,
}: {
  casePath: string;
  lead: DetectionLead;
}) {
  const [open, setOpen] = useState(false);
  return (
    <article className={`lead-row lead-${lead.severity.toLowerCase()}`}>
      <div className="lead-severity-rail">
        <span>{lead.severity}</span>
      </div>
      <div className="lead-body">
        <div className="lead-titleline">
          <strong title={lead.title}>{lead.title}</strong>
          <span className="lead-engine">{lead.engine}</span>
          {lead.kev?.map(id=><span className="kev-badge" key={id} title="Rule references a vulnerability in CISA’s Known Exploited Vulnerabilities catalog. Review the evidence to confirm exploitation.">CISA KEV · {id}</span>)}
        </div>
        <code className="lead-target" title={lead.target}>
          <UtcText text={lead.target} />
        </code>
        <div className="lead-meta">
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
          ) : (
            <span>{lead.source}</span>
          )}
          {lead.supporting_events > 0 && (
            <span>
              {lead.supporting_events.toLocaleString()} linked event
              {lead.supporting_events === 1 ? "" : "s"}
            </span>
          )}
        </div>
        <details
          className="lead-source"
          onToggle={(event) => setOpen(event.currentTarget.open)}
        >
          <summary>Inspect matched source</summary>
          {open && <MatchedSource casePath={casePath} id={lead.id} />}
        </details>
      </div>
    </article>
  );
});

// Opening the view twice during a slow rules-directory check shares one check.
// A later visit can still detect engines that were installed or removed.
let checking: Promise<DetectionStatus> | undefined;
function checkEngines() {
  return (checking ??= invoke<DetectionStatus>("detection_status").finally(
    () => {
      checking = undefined;
    },
  ));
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
  skipped: string[];
};

type Props = {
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
  allYara: boolean;
  onAllYara: (enabled: boolean) => void;
  revision: number;
  onScan: () => void;
};

export function RuleMatches({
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
  const [severity, setSeverity] = useState(
    () => lastFilter.current?.severity ?? "All",
  );
  const [page, setPage] = useState(() => lastFilter.current?.page ?? 0);
  const [result, setResult] = useState<LeadPage>();
  const [retry, setRetry] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const list = useRef<HTMLElement>(null);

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
    lastFilter.current = { search, severity, page };
    setLoading(true);
    setError("");
    const timer = window.setTimeout(
      async () => {
        pending = true;
        try {
          const data = await invoke<LeadPage>("detection_page", {
            casePath,
            requestId,
            filter: { search, severity, page },
          });
          if (stale) return;
          setResult(data);
          if (list.current) list.current.scrollTop = 0;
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
      if (pending)
        void invoke("cancel_detection_search", { requestId }).catch(() => {});
    };
  }, [casePath, revision, search, severity, page, retry, lastFilter]);

  const counts = result?.counts;
  const folders = detectionStatus?.folders ?? [];
  const issues = lastScan?.folders?.reduce((n, f) => n + f.issue_count, 0) ?? 0;
  const ready =
    detectionStatus?.ready ||
    (detectionStatus?.file_ready && profile &&
      (!profile.evtx || detectionStatus.event_ready) &&
      (!(profile.evtx || profile.evt || profile.mft) || detectionStatus.artifact_ready));
  const system = profile?.system;
  const scopeText = allYara
    ? "Includes rules for every operating system."
    : !system
      ? "The scan checks the OS first."
      : system === "Mixed" || system === "Unknown" || profile?.full_yara_reason
        ? "All YARA rules apply. " + (profile?.full_yara_reason ||
            (system === "Mixed" ? "Multiple systems detected" : "OS unknown")) + "."
        : `Uses ${system} and general rules.`;
  const blocked = busy && !scanStage && !previewing;
  const start = result ? result.page * result.page_size : 0;
  const end = start + (result?.rows.length ?? 0);
  return (
    <section className="detection-console">
      <div className="detection-statusbar">
        <div className="engine-state">
          <i
            className={
              ready
                ? "ready"
                : detectionStatus || engineError
                  ? "offline"
                  : ""
            }
          />
          <div>
            <strong>
              {!detectionStatus && !engineError
                ? "Checking detection engines…"
                : ready
                  ? detectionStatus?.ready ? "Detection engines ready" : "Required engines ready"
                  : "Rule engines unavailable"}
            </strong>
            {(engineError || detectionStatus?.ready === false) && (
              <button
                className="retry-engines"
                onClick={() => setCheck(check + 1)}
              >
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
                ? (
                    detectionStatus.sigma_rules + detectionStatus.hayabusa_rules
                  ).toLocaleString()
                : "—"}
            </b>
          </span>
          <span>
            <small>ARTIFACT RULES</small>
            <b>
              {detectionStatus
                ? (
                    detectionStatus.chainsaw_rules +
                    detectionStatus.correlation_rules
                  ).toLocaleString()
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
                {unavailable ? "Evidence folder unavailable"
                  : refreshNeeded ? "Confirm the evidence folder" : "Set up evidence first"}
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
                <strong>{previewing ? "Checking…" : system ?? "Not checked"}</strong>
              </div>
              <button
                type="button"
                className="check-system"
                disabled={busy}
                onClick={onPreview}
                title="Identify the operating system without running rules"
              >
                {previewing ? <LoaderCircle className="scan-spinner" size={15} aria-hidden="true" />
                  : <ScanLine size={15} aria-hidden="true" />}
                Check OS
              </button>
            </div>
            <div className="scan-yara">
              <div className="scope-options" role="group" aria-label="YARA rule selection">
                <button disabled={!!scanStage} aria-pressed={!allYara} onClick={() => onAllYara(false)}>Auto</button>
                <button disabled={!!scanStage} aria-pressed={allYara} onClick={() => onAllYara(true)}>All YARA rules</button>
              </div>
              <span role="status" className="scope-hint">
                {scanStage ? scanStage + "…" : blocked ? "Wait for the current task to finish." :
                  previewing ? "Reading file headers. No rules will run." : scopeText}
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
                onKeyDown={(event) => { if (event.key === "Escape") setHideHint(true); }}
              >
                {scanStage ? <LoaderCircle className="scan-spinner" size={16} aria-hidden="true" />
                  : <Radar size={16} aria-hidden="true" />}
                {scanStage ? "Scanning…" : "Analyze evidence"}
              </button>
              <div className="scan-tooltip" role="tooltip" id="analyze-hint" hidden={hideHint}>
                Scan the folder selected in Evidence
                <span>{evidencePath}</span>
              </div>
            </div>
          </div>
        )}
        {scanError && evidencePath && (
          <div className="scan-error" role="alert">
            <span>{scanError}</span>
            <button className="check-system" onClick={onEvidence}>Go to Evidence</button>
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
                  <button type="button" onClick={() => {
                    setFolderError("");
                    void invoke("open_rule_directory").catch((e) => setFolderError(String(e)));
                  }}>Open rules folder</button>
                  <button type="button" disabled={!!scanStage} onClick={() => setCheck(check + 1)}>
                    Refresh folders
                  </button>
                </section>
                {folderError && <span role="alert" className="folder-warning">{folderError}</span>}
                <span>
                  Add a folder such as ELK-Yara here. Each scan checks its subfolders and labels matches with the top folder name.
                </span>
                {folders.map((f) => (
                  <div key={f.name}>{f.name} · {f.files.toLocaleString()} {f.files === 1 ? "file" : "files"}</div>
                ))}
              </div>
            </details>
          )}
          {lastScan && !scanStage && (
            <details className="scope-report">
              <summary>Last scan · {lastScan.layers_run.length} {lastScan.layers_run.length === 1 ? "layer" : "layers"} · {lastScan.yara.excluded
                ? `${lastScan.yara.excluded} YARA rules excluded` : "Full YARA pack"}
                {issues > 0 && <span className="folder-warning"> · {issues} rule {issues === 1 ? "issue" : "issues"}</span>}
              </summary>
              <p>{lastScan.profile.system} · {lastScan.yara.reason}. {lastScan.layers_run.join(" · ")}</p>
              {lastScan.skipped.map((reason) => <div key={reason}>{reason}</div>)}
              {lastScan.folders?.map((folder) => (
                <div key={folder.name} className="folder-result">
                  <strong>{folder.name}</strong>
                  {" · "}{folder.layers.join(", ") || "No applicable rules"}
                  {folder.layers.includes("YARA-X") &&
                    ` · ${folder.yara_rules.toLocaleString()} YARA ${folder.yara_rules === 1 ? "rule" : "rules"} selected · ${folder.matches.toLocaleString()} ${folder.matches === 1 ? "match" : "matches"}`}
                  {folder.issues.map((issue, i) => (
                    <div key={i} className="folder-warning">{issue}</div>
                  ))}
                  {folder.issue_count > folder.issues.length &&
                    <div>Showing {folder.issues.length} of {folder.issue_count} issues</div>}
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
        <div className="severity-tabs">
          {["All", "Critical", "High", "Medium", "Low"].map((level) => (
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
                  ? (level === "All"
                      ? counts.total
                      : (counts.levels[level] ?? 0)
                    ).toLocaleString()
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
                {result.total > 0
                  ? `${(start + 1).toLocaleString()}–${end.toLocaleString()} of `
                  : ""}
                {result.total.toLocaleString()}{" "}
                {result.total === 1 ? "match" : "matches"}
              </span>
            )
          )}
          <button
            disabled={loading || !!error || !result?.page}
            onClick={() => setPage(result!.page - 1)}
          >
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
        <section className="lead-list-modern" ref={list} aria-busy={loading}>
          {error
            ? null
            : result?.rows.length
              ? result.rows.map((lead) => (
                  <LeadRow key={lead.id} casePath={casePath} lead={lead} />
                ))
              : !loading && (
                  <p className="empty-state">
                    {counts?.total
                      ? "No matches for these filters."
                      : "No saved rule matches."}
                  </p>
                )}
        </section>
      </div>
    </section>
  );
}

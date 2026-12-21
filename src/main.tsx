import React, { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import { Channel, invoke } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { open as openDialog } from "@tauri-apps/plugin-dialog";
import {
  ChevronLeft,
  ChevronRight,
  Database,
  Check,
  ExternalLink,
  FileText,
  FolderOpen,
  LoaderCircle,
  LockKeyhole,
  Play,
  Radar,
  RefreshCw,
  Rows3,
  Search,
  SlidersHorizontal,
  Square,
  Trash2,
  X,
} from "lucide-react";
import "./styles.css";
import { ExitConfirmation } from "./ExitConfirmation";
import { UtcText, UtcTime } from "./UtcTime";
import { Updates, useUpdates } from "./Updates";
import { WorkflowNav } from "./WorkflowNav";
import {
  RuleMatches,
  type EvidenceProfile,
  type LeadCounts,
  type LeadFilter,
  type ScanScope,
} from "./RuleMatches";
import { EventTable, type TimelineEvent } from "./EventTable";
import { defaultEventTextSize, EventTextSize, eventTextSizes } from "./EventTextSize";
import {
  batchJobId,
  parserProgress,
  restoredProgress,
  workflowProgress,
  type Stage,
  type View,
} from "./workflow";
const GraphView = lazy(() =>
  import("./GraphView").then((module) => ({ default: module.GraphView })),
);

type CaseSummary = {
  id: string;
  name: string;
  examiner: string;
  path: string;
  created_utc: string;
};
type Artifact = {
  path: string;
  kind: string;
  parser: string;
  size: number;
  confidence: string;
};
type Inventory = {
  profile?: EvidenceProfile;
  save_warning?: string;
  files: number;
  bytes: number;
  has_readable_evidence: boolean;
  detected: Record<string, number>;
  artifacts: Artifact[];
  truncated: boolean;
  unreadable: number;
};
type SavedEvidence = { path: string; inventory: Inventory | null; available?: boolean };
type EvidenceImport = {
  path: string;
  files: number;
  bytes: number;
  manifest: string;
  reused: boolean;
};
type EventPage = {
  rows: TimelineEvent[];
  total: number;
  page: number;
  page_size: number;
};
type EventFilter = {
  search: string;
  artifact_type: string[];
  event_type: string[];
  host: string[];
  user: string[];
  from_utc: string;
  to_utc: string;
  page: number;
  page_size: number;
};
type EventFilterOptions = {
  artifact_types: string[];
  event_types: string[];
  hosts: string[];
  users: string[];
};
const emptyFilter: EventFilter = {
  search: "", artifact_type: [], event_type: [], host: [], user: [],
  from_utc: "", to_utc: "", page: 0, page_size: 100,
};
const emptyPage: EventPage = { rows: [], total: 0, page: 0, page_size: 100 };
function readExplorerSetting(key: string) {
  try {
    return localStorage.getItem(`vamphunt:explorer-${key}`);
  } catch {
    return null;
  }
}
const emptyOptions: EventFilterOptions = { artifact_types: [], event_types: [], hosts: [], users: [] };
type Relationship = {
  source_type: string;
  source_value: string;
  target_type: string;
  target_value: string;
  relation: string;
  event_count: number;
  first_seen: string | null;
  last_seen: string | null;
};
type Overview = { events: number; entities: number; relationships: number };
type Finding = {
  id: number;
  title: string;
  severity: string;
  status: string;
  notes: string;
  created_utc: string;
  updated_utc: string;
  evidence_count: number;
};
type SourceRecord = {
  event_id: number;
  database: string;
  table: string;
  row_reference: string;
  fields: Record<string, unknown>;
};
type ParserJob = {
  job_id: string;
  parser: string;
  status: string;
  phase: string;
  input: string;
  output: string | null;
  started_utc: string;
  updated_utc: string;
  completed_utc: string | null;
  normalized_events: number;
  message: string;
};
type ParserResult = {
  job_id: string;
  status: string;
  output: string;
  normalized: number;
};
type ArchiveResult = {
  path: string;
  files: number;
  bytes: number;
  sha256: string;
};
type DetectionRunSummary = ScanScope & {
  yara_new_leads: number;
  hayabusa_new_leads: number;
  chainsaw_new_leads: number;
  correlation_new_leads: number;
  total_new_leads: number;
  files_considered: number;
  evtx_files: number;
};

type GeneratedReport = {
  name: string;
  path: string;
  kind: string;
  bytes: number;
  modified_utc: string;
};

type ReportTab = "findings" | "build" | "generated";
const reportSeverityOptions = ["Critical", "High", "Medium", "Low", "Unknown"];

const humanSize = (bytes: number) =>
  bytes < 1024
    ? `${bytes} Bytes`
    : bytes < 1048576
      ? `${(bytes / 1024).toFixed(1)} KB`
      : bytes < 1073741824
        ? `${(bytes / 1048576).toFixed(1)} MB`
        : `${(bytes / 1073741824).toFixed(2)} GB`;

const readablePath = (value: string) =>
  value.replaceAll("\\\\?\\UNC\\", "\\\\").replaceAll("\\\\?\\", "");

function VampHuntLogo({ size = 24 }: { size?: number }) {
  return (
    <svg
      aria-hidden="true"
      width={size}
      height={size}
      viewBox="0 0 40 40"
      focusable="false"
    >
      <g
        fill="none"
        stroke="currentColor"
        strokeWidth="5.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      >
        <path d="M24 6 L10.5 19.5 L12.4 21.4" />
        <path d="M17.2 31.2 L28.2 20.2" />
      </g>
      <rect x="18.2" y="17.9" width="3.8" height="3.8" rx="0.5" fill="currentColor" />
    </svg>
  );
}

function PathField({
  value,
  onChange,
  placeholder,
  browseTitle,
  directory = true,
  extensions,
  autoFocus = false,
  disabled = false,
  onError,
}: {
  value: string;
  onChange: (value: string) => void;
  placeholder: string;
  browseTitle: string;
  directory?: boolean;
  extensions?: string[];
  autoFocus?: boolean;
  disabled?: boolean;
  onError?: (message: string) => void;
}) {
  const browse = async () => {
    try {
      const selected = await openDialog({
        title: browseTitle,
        directory,
        multiple: false,
        defaultPath: value.trim() || undefined,
        filters:
          !directory && extensions
            ? [{ name: browseTitle, extensions }]
            : undefined,
      });
      if (typeof selected === "string") onChange(selected);
    } catch (error) {
      onError?.(String(error));
    }
  };

  return (
    <div className="path-field">
      <input
        autoFocus={autoFocus}
        value={readablePath(value)}
        placeholder={placeholder}
        disabled={disabled}
        onChange={(event) => onChange(event.target.value)}
      />
      <button
        type="button"
        className="path-browse"
        disabled={disabled}
        onClick={() => void browse()}
      >
        <FolderOpen size={14} />
        Browse
      </button>
    </div>
  );
}

const desktopWindow = getCurrentWindow();

function WindowTitleBar({ onClose }: { onClose: () => void }) {
  const [maximized, setMaximized] = useState(false);

  useEffect(() => {
    let unlisten: () => void = () => {};
    const syncMaximized = () =>
      desktopWindow
        .isMaximized()
        .then(setMaximized)
        .catch(() => undefined);

    void syncMaximized();
    desktopWindow
      .onResized(syncMaximized)
      .then((stopListening) => {
        unlisten = stopListening;
      })
      .catch(() => undefined);
    return () => unlisten();
  }, []);

  const toggleMaximize = async () => {
    await desktopWindow.toggleMaximize();
    setMaximized(await desktopWindow.isMaximized());
  };

  return (
    <div
      className="window-titlebar"
      data-tauri-drag-region
      onDoubleClick={(event) => {
        if ((event.target as HTMLElement).closest("button")) return;
        void toggleMaximize();
      }}
    >
      <div className="window-drag-surface" data-tauri-drag-region />
      <div className="window-controls">
        <button
          type="button"
          aria-label="Minimize"
          title="Minimize"
          onClick={() => void desktopWindow.minimize()}
        >
          <span className="window-icon window-icon-minimize" />
        </button>
        <button
          type="button"
          aria-label={maximized ? "Restore" : "Maximize"}
          title={maximized ? "Restore" : "Maximize"}
          onClick={() => void toggleMaximize()}
        >
          <span
            className={`window-icon ${maximized ? "window-icon-restore" : "window-icon-maximize"}`}
          />
        </button>
        <button
          type="button"
          className="window-close"
          aria-label="Close"
          title="Close"
          onClick={onClose}
        >
          <X size={14} strokeWidth={1.5} />
        </button>
      </div>
    </div>
  );
}

function MultiFilter({
  label,
  options,
  selected,
  onChange,
}: {
  label: string;
  options: string[];
  selected: string[];
  onChange: (values: string[]) => void;
}) {
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const close = (event: MouseEvent) => {
      if (!root.current?.contains(event.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, []);
  const toggle = (value: string) =>
    onChange(
      selected.includes(value)
        ? selected.filter((item) => item !== value)
        : [...selected, value],
    );
  return (
    <div className="multi-filter" ref={root}>
      <button
        type="button"
        className={selected.length ? "has-selection" : ""}
        onClick={() => setOpen((value) => !value)}
      >
        <span>{selected.length ? `${selected.length} selected` : label}</span>
        <b>⌄</b>
      </button>
      {open && (
        <div className="multi-menu">
          <header>
            <strong>{label}</strong>
            {selected.length > 0 && (
              <button type="button" onClick={() => onChange([])}>
                Clear
              </button>
            )}
          </header>
          <div>
            {options.length === 0 ? (
              <p>No values found</p>
            ) : (
              options.map((value) => (
                <label key={value}>
                  <input
                    type="checkbox"
                    checked={selected.includes(value)}
                    onChange={() => toggle(value)}
                  />
                  <span title={value}>{value}</span>
                </label>
              ))
            )}
          </div>
        </div>
      )}
    </div>
  );
}

function App() {
  const updates = useUpdates();
  const exitDialog = useRef<HTMLDialogElement>(null);
  const [showUpdates, setShowUpdates] = useState(false);
  const [restarting, setRestarting] = useState(false);
  const parserReady = updates.parser?.state === "ready" && updates.task !== "vamparser";
  const [activeCase, setActiveCase] = useState<CaseSummary | null>(null);
  const currentCase = useRef<CaseSummary | null>(null);
  const [casesRoot, setCasesRoot] = useState("C:\\DFIR\\Cases");
  const [caseName, setCaseName] = useState("");
  const [examiner, setExaminer] = useState("");
  const [openPath, setOpenPath] = useState("");
  const [evidencePath, setEvidencePath] = useState("");
  const [validating, setValidating] = useState(false);
  const [parserError, setParserError] = useState<string>();
  const [batchRunning, setBatchRunning] = useState(false);
  const [savedEvidence, setSavedEvidence] = useState<SavedEvidence | null>(null);
  // The text field in Evidence can contain an unfinished edit. Only a
  // successful discovery or a restored case record can supply a scan target.
  const evidence = savedEvidence?.path === evidencePath ? savedEvidence : null;
  const inventory = evidence?.inventory ?? null;
  const scanPath =
    evidence && evidence.available !== false && (!inventory || inventory.has_readable_evidence)
      ? evidence.path
      : "";
  const [scanError, setScanError] = useState("");
  const [restored, setRestored] = useState<{
    path: string;
    validated: boolean;
    parsed: boolean;
  } | null>(null);
  const [message, setMessage] = useState("Create or open a case to begin.");
  const [working, setBusy] = useState(false);
  const [view, setView] = useState<View>("case");
  const [overview, setOverview] = useState<Overview | null>(null);
  const [relationships, setRelationships] = useState<Relationship[] | null>(null);
  const [edgeError, setEdgeError] = useState("");
  const [dataRevision, setDataRevision] = useState(0);
  const [selectedEvents, setSelectedEvents] = useState<number[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [findingTitle, setFindingTitle] = useState("");
  const [findingSeverity, setFindingSeverity] = useState("Medium");
  const [findingNotes, setFindingNotes] = useState("");
  const [sourceRecord, setSourceRecord] = useState<SourceRecord | null>(null);
  const [originalTimes, setOriginalTimes] = useState(false);
  const [jobs, setJobs] = useState<ParserJob[]>([]);
  const [activeJobId, setActiveJobId] = useState<string | null>(null);
  const [scanStage, setScanStage] = useState("");
  const [previewing, setPreviewing] = useState(false);
  const [preview, setPreview] = useState<{ path: string; profile: EvidenceProfile } | null>(null);
  const [allYara, setAllYara] = useState(false);
  const [lastScan, setLastScan] = useState<{ path: string; result: DetectionRunSummary } | null>(null);
  const [scanRevision, setScanRevision] = useState(0);
  const busy = working || validating || batchRunning || !!activeJobId || !!scanStage || previewing || restarting;
  const [backupDirectory, setBackupDirectory] = useState("C:\\DFIR\\Backups");
  const [importPath, setImportPath] = useState("");
  const [leadCounts, setLeadCounts] = useState<LeadCounts | null>(null);
  const lastLeadFilter = useRef<LeadFilter | null>(null);
  const [countError, setCountError] = useState("");
  const [recentCases, setRecentCases] = useState<CaseSummary[]>(() => {
    try {
      const saved = JSON.parse(
        localStorage.getItem("vamphunt:cases") || "[]",
      ) as CaseSummary[];
      return saved.map((item) => ({
        ...item,
        path: readablePath(item.path),
      }));
    } catch {
      return [];
    }
  });
  const [caseAction, setCaseAction] = useState<
    "none" | "create" | "open" | "import"
  >("none");
  const [caseToDelete, setCaseToDelete] = useState<CaseSummary | null>(null);
  const [deleteError, setDeleteError] = useState("");
  const [reportTab, setReportTab] = useState<ReportTab>("findings");
  const [reportSeverities, setReportSeverities] = useState<string[]>(
    reportSeverityOptions,
  );
  const [includeReportFindings, setIncludeReportFindings] = useState(true);
  const [includeReportLeads, setIncludeReportLeads] = useState(true);
  const [generatedReports, setGeneratedReports] = useState<GeneratedReport[]>([]);
  const [reportToDelete, setReportToDelete] = useState<GeneratedReport | null>(null);
  const [reportDeleteError, setReportDeleteError] = useState("");
  const [eventPage, setEventPage] = useState<EventPage>(emptyPage);
  const events = eventPage.rows;
  const [eventFilter, setEventFilter] = useState(emptyFilter);
  const [loadingEvents, setLoadingEvents] = useState(false);
  const [eventError, setEventError] = useState("");
  const eventRequest = useRef<string | null>(null);
  const sourceRequest = useRef(0);
  const lastFilter = useRef(emptyFilter);
  const [loadingOptions, setLoadingOptions] = useState(false);
  const [optionError, setOptionError] = useState("");
  const [showFilters, setShowFilters] = useState(false);
  const [eventDensity, setEventDensity] = useState<"compact" | "comfortable">(
    () => readExplorerSetting("density") === "comfortable" ? "comfortable" : "compact",
  );
  const [eventTextSize, setEventTextSize] = useState(() => {
    const saved = Number(readExplorerSetting("text-size"));
    return eventTextSizes.includes(saved) ? saved : defaultEventTextSize;
  });
  useEffect(() => {
    try {
      localStorage.setItem("vamphunt:explorer-density", eventDensity);
      localStorage.setItem("vamphunt:explorer-text-size", String(eventTextSize));
    } catch {
      // Keep the display preferences in memory if the profile is read-only.
    }
  }, [eventDensity, eventTextSize]);
  const [filterOptions, setFilterOptions] = useState(emptyOptions);
  const [visibleColumns, setVisibleColumns] = useState<string[]>([
    "time",
    "type",
    "host",
    "user",
    "process",
    "path",
    "summary",
    "source",
  ]);
  function snapshot() {
    const scroll = [".workspace", ".event-table", ".lead-list-modern"].map(selector => {
      const el = document.querySelector(selector);
      return {selector, top: el?.scrollTop ?? 0, left: el?.scrollLeft ?? 0};
    });
    return { activeCase, view, eventFilter, appliedFilter:lastFilter.current, visibleColumns, showFilters,
      selectedEvents, eventId:sourceRecord?.event_id, leadFilter:lastLeadFilter.current, reportTab,
      findingTitle, findingSeverity, findingNotes, reportSeverities, includeReportFindings, includeReportLeads,
      evidencePath, allYara, casesRoot, backupDirectory, caseAction, openPath, caseName, examiner,
      importPath, scroll, graph:graphState.current?.(), lastScan, preview };
  }
  type Snapshot = ReturnType<typeof snapshot>;
  const restoring = useRef<Snapshot | null>(null);
  const graphState = useRef<(() => import("./GraphView").GraphState) | null>(null);
  const graphResume = useRef<import("./GraphView").GraphState | undefined>(undefined);
  const inspected = useRef<number | undefined>(undefined);

  async function restartUpdate() {
    if (busy || running || updates.task || !updates.staged) return;
    const token = crypto.randomUUID().replaceAll("-", "");
    setRestarting(true);
    try {
      const value = {...snapshot(), maximized:await desktopWindow.isMaximized()};
      const data=JSON.stringify(value);
      localStorage.setItem("vamphunt:resume:"+token,data);
      if(localStorage.getItem("vamphunt:resume:"+token)!==data)throw new Error("Could not save the current workspace.");
      await invoke("restart_update", { token });
    } catch(e) {
      setRestarting(false);
      updates.setNotice("Restart cancelled. " + String(e));
      localStorage.removeItem("vamphunt:resume:"+token);
    }
  }

  useEffect(() => {
    let stopped=false;
    void (async()=>{
      const info=await invoke<[string,string]|null>("resume_update").catch(()=>null);
      if(stopped||!info)return;
      const [token,result]=info;
      const key="vamphunt:resume:"+token;
      setRestarting(true);
      try {
        const data=localStorage.getItem(key);
        if(!data)throw new Error("The saved workspace is unavailable.");
        const saved=JSON.parse(data) as Snapshot & {maximized:boolean};
        if(saved.maximized)await desktopWindow.toggleMaximize().catch(()=>{});
        if(stopped)return;
        setCasesRoot(saved.casesRoot);setBackupDirectory(saved.backupDirectory);
        setCaseName(saved.caseName);setExaminer(saved.examiner);setOpenPath(saved.openPath);
        setImportPath(saved.importPath);setCaseAction(saved.caseAction);
        if(saved.activeCase){
          const opened=await invoke<CaseSummary>("open_case",{casePath:saved.activeCase.path});
          if(opened.id!==saved.activeCase.id)throw new Error("Case identity changed. Your saved session was retained.");
          if(stopped)return;
          restoring.current=saved;
          await activateCase(opened);
          if(stopped)return;
          setView(saved.view);
          setFindingTitle(saved.findingTitle);setFindingNotes(saved.findingNotes);setFindingSeverity(saved.findingSeverity);
          setIncludeReportFindings(saved.includeReportFindings);setIncludeReportLeads(saved.includeReportLeads);
          setReportSeverities(saved.reportSeverities);setVisibleColumns(saved.visibleColumns);
          if (saved.evidencePath !== localStorage.getItem("vamphunt:evidence:" + opened.path))
            setEvidencePath(saved.evidencePath);
          setAllYara(saved.allYara);setLastScan(saved.lastScan);setPreview(saved.preview);
          lastLeadFilter.current=saved.leadFilter;
          graphResume.current=saved.graph;
          inspected.current=saved.eventId;
          const pending=saved.scroll.filter(s=>s.top||s.left);
          let retries=0;
          const timer=window.setInterval(()=>{
            for(let i=pending.length-1;i>=0;i--){
              const {selector,top,left}=pending[i];
              const el=document.querySelector(selector);
              if(el&&el.scrollHeight>=top+el.clientHeight&&el.scrollWidth>=left+el.clientWidth){
                el.scrollTo(left,top);pending.splice(i,1);
              }
            }
            if(!pending.length||++retries>150)window.clearInterval(timer);
          },100);
        }
        await invoke("update_ready",{token});
        localStorage.removeItem(key);
        setMessage(result==="restored"?"Update failed. Previous version restored.":"Update complete. Workspace restored.");
      }catch(e){setMessage("Could not resume after updating. "+String(e));}
      finally{if(!stopped)setRestarting(false);}
    })();
    return ()=>{stopped=true;};
  },[]);
  useEffect(() => {
    if(showUpdates)void updates.refreshParser();
  },[showUpdates, updates.refreshParser]);

  useEffect(() => {
    if (recentCases.length === 0) return;
    let stopped = false;
    const savedCases = [...recentCases];
    Promise.all(
      savedCases.map(async (item) => {
        try {
          return await invoke<CaseSummary>("open_case", {
            casePath: item.path,
          });
        } catch {
          return null;
        }
      }),
    ).then((checkedCases) => {
      if (stopped) return;
      const checkedIds = new Set(savedCases.map((item) => item.id));
      const available = new Map(
        checkedCases
          .filter((item): item is CaseSummary => item !== null)
          .map((item) => [item.id, item]),
      );
      setRecentCases((current) => {
        const next = current.flatMap((item) => {
          if (!checkedIds.has(item.id)) return [item];
          const verified = available.get(item.id);
          return verified ? [{ ...verified, path: readablePath(verified.path) }] : [];
        });
        localStorage.setItem("vamphunt:cases", JSON.stringify(next));
        return next;
      });
    });
    return () => {
      stopped = true;
    };
    // Recent paths are checked once when the application starts.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (!activeCase) {
      setJobs([]);
      return;
    }
    let stopped = false;
    let timer: number;
    async function refresh(casePath: string) {
      try {
        const records = await invoke<ParserJob[]>("list_parser_jobs", { casePath });
        if (!stopped) {
          setJobs((previous) =>
            previous.length === records.length && records.every((job, i) =>
              job.job_id === previous[i].job_id && job.status === previous[i].status &&
              job.phase === previous[i].phase && job.updated_utc === previous[i].updated_utc
            ) ? previous : records,
          );
        }
      } catch (error) {
        if (!stopped) setMessage(String(error));
      }
      if (!stopped) {
        timer = window.setTimeout(() => void refresh(casePath), activeJobId ? 700 : 10000);
      }
    }
    void refresh(activeCase.path);
    return () => {
      stopped = true;
      window.clearTimeout(timer);
    };
  }, [activeCase, activeJobId]);

  useEffect(() => {
    const saved=activeCase && restoring.current?.activeCase?.id===activeCase.id?restoring.current:null;
    if(activeCase) restoring.current=null;
    setEventPage(emptyPage);
    setEventFilter(saved?.eventFilter??emptyFilter);
    lastFilter.current = saved?.appliedFilter??emptyFilter;
    setShowFilters(saved?.showFilters??false);
    setFilterOptions(emptyOptions);
    setOptionError("");
    setEventError("");
    setEdgeError("");
    sourceRequest.current++;
    setRelationships(null);
    setSelectedEvents(saved?.selectedEvents??[]);
    setSourceRecord(null);
    setFindings([]);
    setLeadCounts(null);
    lastLeadFilter.current = saved?.leadFilter??null;
    setReportTab(saved?.reportTab??"findings");
    if(!saved)graphResume.current=undefined;
    if (!activeCase) {
      setOverview(null);
      return;
    }

    let stopped = false;
    const casePath = activeCase.path;
    invoke<Finding[]>("list_findings", { casePath }).then((items) => {
      if (!stopped) setFindings(items);
    }).catch(() => {
      if (!stopped) setFindings([]);
    });
    return () => { stopped = true; };
  }, [activeCase]);

  // Report selection uses whole-case totals, independent of the matches page.
  useEffect(() => {
    if (!activeCase || view !== "report" || reportTab !== "build") return;
    let stale = false;
    setLeadCounts(null);
    setCountError("");
    invoke<LeadCounts>("detection_counts", { casePath: activeCase.path })
      .then((counts) => { if (!stale) setLeadCounts(counts); })
      .catch((error) => { if (!stale) setCountError(String(error)); });
    return () => { stale = true; };
  }, [activeCase, view, reportTab, scanRevision]);

  useEffect(() => {
    if (!activeCase || view !== "connections" || relationships) return;
    let stale = false;
    setEdgeError("");
    invoke<Relationship[]>("relationship_edges", {
      casePath: activeCase.path, limit: 500,
    }).then((edges) => {
      if (!stale) setRelationships(edges);
    }).catch((error) => {
      if (!stale) setEdgeError(String(error));
    });
    return () => { stale = true; };
  }, [activeCase, view, dataRevision, relationships]);

  async function refreshFindings() {
    if (!activeCase) return;
    try {
      setFindings(
        await invoke<Finding[]>("list_findings", { casePath: activeCase.path }),
      );
    } catch (error) {
      setFindings([]);
      setMessage(String(error));
    }
  }
  async function previewSystem() {
    if (busy || running || !activeCase || !scanPath) return;
    setScanError("");
    setPreviewing(true);
    try {
      const profile = await invoke<EvidenceProfile>("evidence_profile", {
        casePath: activeCase.path,
        evidencePath: scanPath,
      });
      if (currentCase.current !== activeCase) return;
      setPreview({ path: scanPath, profile });
      setMessage(
        `Evidence OS · ${profile.system}. ${profile.evtx.toLocaleString()} EVTX files and ${profile.mft.toLocaleString()} MFT files. No rules were run.`,
      );
    } catch (error) {
      if (currentCase.current === activeCase) {
        setScanError(String(error));
        setMessage("Could not check the evidence OS.");
      }
    } finally {
      setPreviewing(false);
    }
  }

  async function runDetections() {
    if (busy || running || !activeCase || !scanPath) return;
    setScanError("");
    setScanStage("Starting scan");
    let finished = false;
    setMessage("Checking the selected evidence and choosing compatible rules…");
    try {
      const onProgress = new Channel<string>((stage) => {
        if (!finished && currentCase.current === activeCase) setScanStage(stage);
      });
      const result = await invoke<DetectionRunSummary>("run_detection_scan", {
        casePath: activeCase.path,
        evidencePath: scanPath,
        allYara,
        onProgress,
      });
      if (currentCase.current !== activeCase) return;
      setLastScan({ path: scanPath, result });
      setPreview(null);
      const issues = result.folders?.reduce((n, f) => n + f.issue_count, 0) ?? 0;
      setMessage(
        `Analysis completed. ${result.total_new_leads.toLocaleString()} new leads from ${result.files_considered.toLocaleString()} files. ` +
        (result.yara.excluded
          ? `${result.yara.excluded.toLocaleString()} YARA rules excluded by OS.`
          : `Full YARA pack. ${result.yara.reason}.`) +
        (issues ? ` Check Last scan for ${issues} rule folder ${issues === 1 ? "issue" : "issues"}.` : ""),
      );
    } catch (error) {
      if (currentCase.current === activeCase) {
        setScanError(String(error));
        setMessage("Analysis stopped. Review the error in Rule matches.");
      }
    } finally {
      finished = true;
      setScanStage("");
      // A later engine may fail after an earlier layer saved valid leads.
      setLeadCounts(null);
      setScanRevision((value) => value + 1);
    }
  }
  async function createFinding() {
    if (!activeCase) return;
    try {
      await invoke<number>("create_finding", {
        casePath: activeCase.path,
        title: findingTitle,
        severity: findingSeverity,
        notes: findingNotes,
        eventIds: selectedEvents,
      });
      setFindingTitle("");
      setFindingNotes("");
      setSelectedEvents([]);
      await refreshFindings();
      setMessage("Finding created with supporting events.");
    } catch (error) {
      setMessage(String(error));
    }
  }
  async function generateReport() {
    if (!activeCase) return;
    setBusy(true);
    try {
      const excludedFindingIds = findings
        .filter(
          (item) =>
            !includeReportFindings || !reportSeverities.includes(item.severity),
        )
        .map((item) => item.id);
      const path = await invoke<string>("generate_html_report", {
        casePath: activeCase.path,
        excludedFindingIds,
        excludedLeadIds: [],
        leadSeverities: includeReportLeads
          ? reportSeverities.filter(level => level !== "Unknown" || leadCounts?.levels.Unknown)
          : [],
      });
      await refreshGeneratedReports();
      setMessage(`Report saved: ${path}`);
    } catch (error) {
      setMessage(String(error));
    } finally {
      setBusy(false);
    }
  }
  async function refreshGeneratedReports() {
    if (!activeCase) return;
    try {
      const reports = await invoke<GeneratedReport[]>("list_generated_reports", {
        casePath: activeCase.path,
      });
      if (currentCase.current === activeCase) setGeneratedReports(reports);
    } catch (error) {
      setMessage(String(error));
    }
  }
  async function loadReport(tab: ReportTab = reportTab) {
    if (!activeCase) return;
    setView("report");
    setReportTab(tab);
    try {
      const [allFindings, allReports] = await Promise.all([
        invoke<Finding[]>("list_findings", { casePath: activeCase.path }),
        invoke<GeneratedReport[]>("list_generated_reports", {
          casePath: activeCase.path,
        }),
      ]);
      if (currentCase.current !== activeCase) return;
      setFindings(allFindings);
      setGeneratedReports(allReports);
    } catch (error) {
      setMessage(String(error));
    }
  }
  function rememberCase(value: CaseSummary) {
    const normalized = { ...value, path: readablePath(value.path) };
    setRecentCases((current) => {
      const next = [
        normalized,
        ...current.filter((item) => item.id !== normalized.id),
      ].slice(0, 12);
      localStorage.setItem("vamphunt:cases", JSON.stringify(next));
      return next;
    });
  }
  function forgetRecentCase(value: CaseSummary) {
    setRecentCases((current) => {
      const next = current.filter((item) => item.id !== value.id);
      localStorage.setItem("vamphunt:cases", JSON.stringify(next));
      return next;
    });
    localStorage.removeItem(`vamphunt:evidence:${value.path}`);
  }
  // Read the case records together before displaying the workflow. Reopening
  // never walks raw evidence or starts a parser or rule engine.
  async function activateCase(value: CaseSummary, restore = true) {
    const args = { casePath: value.path };
    let discovery: SavedEvidence | null = null;
    let history: ParserJob[] | null = null;
    let summary: Overview | null = null;
    let reports: GeneratedReport[] = [];
    const unavailable: string[] = [];
    if (restore) {
      setMessage("Loading saved investigation…");
      const [evidence, jobs, overview, outputs] = await Promise.allSettled([
        invoke<SavedEvidence | null>("restore_evidence", args),
        invoke<ParserJob[]>("list_parser_jobs", args),
        invoke<Overview>("investigation_overview", args),
        invoke<GeneratedReport[]>("list_generated_reports", args),
      ]);
      if (evidence.status === "fulfilled") discovery = evidence.value;
      else unavailable.push("saved inventory");
      if (jobs.status === "fulfilled") history = jobs.value;
      else unavailable.push("job history");
      if (overview.status === "fulfilled") summary = overview.value;
      else if (history?.some((job) => job.status === "completed"))
        unavailable.push("investigation database");
      if (outputs.status === "fulfilled") reports = outputs.value;
      else unavailable.push("report list");
    }
    const root = `${value.path}\\EVIDENCE`;
    const saved = localStorage.getItem(`vamphunt:evidence:${value.path}`);
    const hint =
      saved &&
      (saved === root || saved.startsWith(root + "\\")) &&
      !saved.split(/[\\/]/).includes("..")
        ? saved
        : root;
    const path = discovery?.path ?? (restore ? hint : root);
    currentCase.current = value;
    setActiveCase(value);
    setJobs(history ?? []);
    setParserError(undefined);
    setSavedEvidence(discovery);
    setScanError("");
    setLastScan(null);
    setPreview(null);
    setAllYara(false);
    setOverview(summary);
    setGeneratedReports(reports);
    setRestored(
      restore
        ? { path, ...restoredProgress(history, summary?.events ?? 0, !!discovery) }
        : null,
    );
    setEvidencePath(path);
    setMessage(
      `${restore ? "Opened" : "Created"} ${value.id}` +
      (unavailable.length ? `. Could not load ${unavailable.join(", ")}.` : ""),
    );
  }

  function changeEvidencePath(path: string) {
    setEvidencePath(path);
    setScanError("");
    setParserError(undefined);
  }

  async function exportTimeline() {
    if (!activeCase) return;
    setBusy(true);
    try {
      const path = await invoke<string>("export_timeline_csv", {
        casePath: activeCase.path,
      });
      await refreshGeneratedReports();
      setMessage(`Timeline CSV saved: ${path}`);
    } catch (error) {
      setMessage(String(error));
    } finally {
      setBusy(false);
    }
  }
  async function openGeneratedReport(item: GeneratedReport) {
    if (!activeCase) return;
    try {
      await invoke("open_generated_report", {
        casePath: activeCase.path,
        reportPath: item.path,
      });
      setMessage(`Opened ${item.name}.`);
    } catch (error) {
      setMessage(String(error));
    }
  }
  async function revealGeneratedReport(item: GeneratedReport) {
    if (!activeCase) return;
    try {
      await invoke("reveal_generated_report", {
        casePath: activeCase.path,
        reportPath: item.path,
      });
      setMessage(`Showing ${item.name} in Explorer.`);
    } catch (error) {
      setMessage(String(error));
    }
  }
  function requestReportDeletion(item: GeneratedReport) {
    setReportDeleteError("");
    setReportToDelete(item);
  }
  function cancelReportDeletion() {
    if (busy) return;
    setReportDeleteError("");
    setReportToDelete(null);
  }
  async function deleteGeneratedReport() {
    if (!activeCase || !reportToDelete) return;
    const target = reportToDelete;
    setBusy(true);
    setReportDeleteError("");
    try {
      await invoke<string>("delete_generated_report", {
        casePath: activeCase.path,
        reportPath: target.path,
      });
      setGeneratedReports((current) =>
        current.filter((item) => item.path !== target.path),
      );
      setReportToDelete(null);
      setMessage(`Deleted ${target.name}.`);
    } catch (error) {
      setReportDeleteError(String(error));
    } finally {
      setBusy(false);
    }
  }
  function toggleReportSeverity(severity: string) {
    setReportSeverities((current) =>
      current.includes(severity)
        ? current.filter((item) => item !== severity)
        : reportSeverityOptions.filter(
            (item) => item === severity || current.includes(item),
          ),
    );
  }
  async function setFindingStatus(id: number, status: string) {
    if (!activeCase) return;
    try {
      await invoke("update_finding_status", {
        casePath: activeCase.path,
        id,
        status,
      });
      await refreshFindings();
      setMessage(`Finding marked ${status}.`);
    } catch (error) {
      setMessage(String(error));
    }
  }
  const toggleEvent = useCallback((id: number) => {
    setSelectedEvents((current) =>
      current.includes(id)
        ? current.filter((value) => value !== id)
        : [...current, id],
    );
  }, []);
  const inspectEvent = useCallback(async (id: number) => {
    if (!activeCase) return;
    const request = ++sourceRequest.current;
    try {
      const record = await invoke<SourceRecord>("event_source_record", {
        casePath: activeCase.path, eventId: id,
      });
      if (request === sourceRequest.current) {
        setOriginalTimes(false);
        setSourceRecord(record);
      }
    } catch (error) {
      if (request === sourceRequest.current) setMessage(String(error));
    }
  }, [activeCase]);

  async function refreshOverview(value: CaseSummary) {
    const summary = await invoke<Overview>("investigation_overview", {
      casePath: value.path,
    });
    if (currentCase.current === value) {
      setOverview(summary);
      setFilterOptions(emptyOptions);
      setRelationships(null);
      setDataRevision((revision) => revision + 1);
    }
  }

  async function createCase() {
    setBusy(true);
    try {
      const result = await invoke<CaseSummary>("create_case", {
        basePath: casesRoot,
        name: caseName,
        examiner,
      });
      await activateCase(result, false);
      rememberCase(result);
      setOpenPath(result.path);
      setCaseAction("none");
    } catch (error) {
      setMessage(String(error));
    } finally {
      setBusy(false);
    }
  }

  async function openCase() {
    setBusy(true);
    try {
      const result = await invoke<CaseSummary>("open_case", {
        casePath: openPath,
      });
      await activateCase(result);
      rememberCase(result);
      setCaseAction("none");
    } catch (error) {
      setMessage(String(error));
    } finally {
      setBusy(false);
    }
  }

  async function discover() {
    if (!activeCase) return;
    setValidating(true);
    setScanError("");
    setParserError(undefined);
    try {
      setMessage(
        reviewingSavedEvidence
          ? "Refreshing the artifact list from case evidence…"
          : "Copying evidence into the active case and recording SHA-256 values...",
      );
      const imported = reviewingSavedEvidence
        ? null
        : await invoke<EvidenceImport>("import_evidence", {
            casePath: activeCase.path,
            sourcePath: evidencePath,
          });
      const directory = imported?.path ?? evidencePath;
      const result = await invoke<Inventory>("inventory_evidence", {
        casePath: directory,
        investigationPath: activeCase.path,
      });
      if (!result.has_readable_evidence) {
        if (evidence) setSavedEvidence({ ...evidence, available: false });
        setMessage("No readable evidence files found. Choose a folder containing collected files.");
        return;
      }
      setEvidencePath(directory);
      setLastScan(null);
      setPreview(null);
      setSavedEvidence({ path: directory, inventory: result, available: true });
      localStorage.setItem(`vamphunt:evidence:${activeCase.path}`, directory);
      const source = imported && !imported.reused
        ? `Imported and hashed ${imported.files.toLocaleString()} files (${humanSize(imported.bytes)}).`
        : "Using case evidence.";
      setMessage(
        `${source} ${result.artifacts.length.toLocaleString()} supported artifacts found.` +
        (result.unreadable ? ` ${result.unreadable.toLocaleString()} files could not be read.` : "") +
        (result.save_warning ? ` ${result.save_warning}` : ""),
      );
    } catch (error) {
      if (evidence) setSavedEvidence({ ...evidence, available: false });
      setMessage(String(error));
    } finally {
      setValidating(false);
    }
  }

  async function runParser(item: Artifact) {
    if (!activeCase) {
      setMessage("Create or open a case first.");
      return;
    }
    setBusy(true);
    setParserError(undefined);
    setMessage(`Running ${item.parser}…`);
    try {
      const result = await executeParser(item);
      if (result.status === "completed") await refreshOverview(activeCase);
      setMessage(
        result.status === "completed"
          ? `Completed and normalized: ${result.output}`
          : result.status === "cancelled"
            ? "Parser cancelled."
            : "Parser failed. Review the case audit record.",
      );
    } catch (error) {
      setMessage(String(error));
    } finally {
      setBusy(false);
    }
  }

  async function executeParser(item: Artifact, jobId: string = crypto.randomUUID()) {
    if (!activeCase) throw new Error("Create or open a case first.");
    if (!parserReady) throw new Error("Restore Vamparser in Updates before parsing.");
    setActiveJobId(jobId);
    try {
      return await invoke<ParserResult>("run_parser", {
        casePath: activeCase.path,
        evidencePath,
        inputPath: item.path,
        parser: item.parser,
        jobId,
      });
    } catch (error) {
      setParserError("Failed");
      void updates.refreshParser();
      throw error;
    } finally {
      setActiveJobId((current) => (current === jobId ? null : current));
    }
  }
  async function openRecent(item: CaseSummary) {
    setBusy(true);
    try {
      const result = await invoke<CaseSummary>("open_case", {
        casePath: item.path,
      });
      await activateCase(result);
      rememberCase(result);
      setOpenPath(result.path);
    } catch (error) {
      const reason = String(error);
      if (reason.includes("not a VampHunt case")) {
        forgetRecentCase(item);
        setMessage(`Removed unavailable ${item.name} from Recent cases.`);
      } else {
        setMessage(reason);
      }
    } finally {
      setBusy(false);
    }
  }

  function requestCaseDeletion(item: CaseSummary) {
    setDeleteError("");
    setCaseToDelete(item);
  }

  function cancelCaseDeletion() {
    if (busy) return;
    setDeleteError("");
    setCaseToDelete(null);
  }

  async function deleteCase() {
    if (!caseToDelete) return;
    const target = caseToDelete;
    setBusy(true);
    setDeleteError("");
    try {
      await invoke<CaseSummary>("delete_case", {
        casePath: target.path,
        expectedId: target.id,
      });
      forgetRecentCase(target);
      if (activeCase?.path === target.path) {
        setActiveCase(null);
        setSavedEvidence(null);
        setView("case");
      }
      setCaseToDelete(null);
      setMessage(`Deleted ${target.name}.`);
    } catch (error) {
      const reason = String(error);
      if (reason.includes("case folder no longer exists")) {
        forgetRecentCase(target);
        if (activeCase?.id === target.id) {
          setActiveCase(null);
          setSavedEvidence(null);
          setView("case");
        }
        setCaseToDelete(null);
        setMessage(`Removed missing ${target.name} from Recent cases.`);
      } else {
        setDeleteError(reason);
      }
    } finally {
      setBusy(false);
    }
  }
  const requestPage = useCallback(async (next: EventFilter) => {
    if (!activeCase) return;
    const requestId = crypto.randomUUID();
    eventRequest.current = requestId;
    setLoadingEvents(true);
    setEventError("");
    try {
      const page = await invoke<EventPage>("explore_events", {
        casePath: activeCase.path, filter: next, requestId,
      });
      if (eventRequest.current !== requestId || currentCase.current !== activeCase) return;
      lastFilter.current = next;
      setEventPage(page);
    } catch (error) {
      if (eventRequest.current === requestId) setEventError(String(error));
    } finally {
      if (eventRequest.current === requestId) {
        eventRequest.current = null;
        setLoadingEvents(false);
      }
    }
  }, [activeCase]);

  function applyEventFilter(next: EventFilter) {
    setEventFilter(next);
    void requestPage(next);
  }

  const stopSearch = useCallback(() => {
    const requestId = eventRequest.current;
    if (requestId) {
      eventRequest.current = null;
      setLoadingEvents(false);
      void invoke("cancel_event_search", { requestId }).catch(() => undefined);
    }
  }, []);

  useEffect(() => {
    if (view !== "explorer" || !activeCase) return;
    if(inspected.current!=null){void inspectEvent(inspected.current);inspected.current=undefined;}
    void requestPage(lastFilter.current);
    return () => {
      sourceRequest.current++;
      stopSearch();
    };
  }, [activeCase, view, dataRevision, requestPage, stopSearch]);

  // Distinct values can require a full table scan. Never gate the first
  // page on them and reuse the lists until the next parser commit.
  useEffect(() => {
    if (!activeCase || view !== "explorer" || !showFilters || filterOptions !== emptyOptions) return;
    let stale = false;
    setLoadingOptions(true);
    setOptionError("");
    invoke<EventFilterOptions>("event_filter_options", { casePath: activeCase.path })
      .then((options) => { if (!stale) setFilterOptions(options); })
      .catch((error) => { if (!stale) setOptionError(String(error)); })
      .finally(() => { if (!stale) setLoadingOptions(false); });
    return () => { stale = true; };
  }, [activeCase, view, showFilters, filterOptions, dataRevision]);

  function toggleColumn(column: string) {
    setVisibleColumns((current) =>
      current.includes(column)
        ? current.filter((value) => value !== column)
        : [...current, column],
    );
  }

  async function backupCase() {
    if (!activeCase) return;
    setBusy(true);
    setMessage("Creating and verifying the case backup...");
    try {
      const result = await invoke<ArchiveResult>("export_case", {
        casePath: activeCase.path,
        destination: backupDirectory,
      });
      setMessage(
        `Backup saved: ${result.path} · ${result.files.toLocaleString()} files · ${humanSize(result.bytes)} · SHA-256 ${result.sha256}`,
      );
    } catch (error) {
      setMessage(String(error));
    } finally {
      setBusy(false);
    }
  }

  async function importCase() {
    setBusy(true);
    setMessage("Verifying and importing the case backup...");
    try {
      const result = await invoke<CaseSummary>("import_case", {
        archivePath: importPath,
        casesRoot,
      });
      await activateCase(result);
      rememberCase(result);
      setOpenPath(result.path);
      setCaseAction("none");
    } catch (error) {
      setMessage(String(error));
    } finally {
      setBusy(false);
    }
  }

  async function cancelActiveJob() {
    if (!activeCase || !activeJobId) return;
    try {
      await invoke("cancel_parser", {
        casePath: activeCase.path,
        jobId: activeJobId,
      });
      setMessage("Stopping the current parser job...");
    } catch (error) {
      setMessage(String(error));
    }
  }

  async function parseDiscovered() {
    if (!activeCase || !inventory || !parserReady) return;
    const directoryParsers = new Set([
      "evtx",
      "prefetch",
      "lnk",
      "jump-lists",
      "recycle-bin",
    ]);
    const tasks: Artifact[] = [];
    const seen = new Set<string>();
    for (const item of inventory.artifacts) {
      const input = directoryParsers.has(item.parser)
        ? evidencePath
        : item.path;
      const key = `${item.parser}|${input.toLowerCase()}`;
      if (!item.parser || seen.has(key)) continue;
      seen.add(key);
      tasks.push({ ...item, path: input });
    }
    if (!tasks.length) {
      setMessage("No supported artifacts are ready to parse.");
      return;
    }
    setBatchRunning(true);
    setParserError(undefined);
    const batch = crypto.randomUUID();
    let completed = 0;
    let cancelled = false;
    const failed: string[] = [];
    try {
      for (let index = 0; index < tasks.length; index += 1) {
        const task = tasks[index];
        setMessage(`Parsing ${index + 1} of ${tasks.length}: ${task.kind}`);
        try {
          const result = await executeParser(
            task,
            batchJobId(batch, tasks.length, index),
          );
          if (result.status === "completed") completed += 1;
          else if (result.status === "cancelled") {
            cancelled = true;
            break;
          } else failed.push(task.kind);
        } catch {
          failed.push(task.kind);
        }
      }
      if (completed) await refreshOverview(activeCase);
      const suffix = failed.length
        ? ` ${failed.length} failed; review the audit records.`
        : "";
      setMessage(
        `${completed} parser jobs completed.${suffix}${cancelled ? " Batch cancelled." : ""}`,
      );
    } catch (error) {
      setMessage(String(error));
    } finally {
      setBatchRunning(false);
    }
  }

  const activeEventFilterCount =
    eventFilter.artifact_type.length +
    eventFilter.event_type.length +
    eventFilter.host.length +
    eventFilter.user.length +
    (eventFilter.from_utc ? 1 : 0) +
    (eventFilter.to_utc ? 1 : 0);

  const { reportSeverityCounts, includedReportFindings, includedReportLeads } = useMemo(() => {
    const counts = includeReportLeads ? leadCounts?.levels ?? {} : {};
    const reportSeverityCounts = { ...counts };
    let includedReportFindings = 0;
    if (includeReportFindings) {
      for (const { severity } of findings) {
        reportSeverityCounts[severity] = (reportSeverityCounts[severity] ?? 0) + 1;
        if (reportSeverities.includes(severity)) includedReportFindings++;
      }
    }
    const includedReportLeads = reportSeverities.reduce(
      (total, level) => total + (counts[level] ?? 0), 0,
    );
    return { reportSeverityCounts, includedReportFindings, includedReportLeads };
  }, [findings, leadCounts, includeReportFindings, includeReportLeads, reportSeverities]);
  const includedReportItems = includedReportFindings + includedReportLeads;
  const excludedReportItems = findings.length + (leadCounts?.total ?? 0) - includedReportItems;

  const progress = useMemo(
    () => parserProgress(jobs, evidencePath),
    [jobs, evidencePath],
  );
  const running = batchRunning || !!activeJobId || progress.running;
  const activeJob = activeJobId ? jobs.find((job) => job.job_id === activeJobId) : undefined;
  const reviewingSavedEvidence = !!evidence || (!!restored?.validated && restored.path === evidencePath);
  const completed = workflowProgress({
    caseOpen: !!activeCase,
    validated: inventory?.has_readable_evidence === true || reviewingSavedEvidence || !!restored?.parsed,
    parsed: progress.complete || !!restored?.parsed,
    relationships: overview?.relationships ?? 0,
    reports: generatedReports,
  });
  const hasParsedRecords = Boolean(
    activeCase &&
      ((overview?.events ?? 0) > 0 ||
        jobs.some((job) => job.status === "completed" && job.normalized_events > 0)),
  );

  function selectStage(stage: Stage) {
    if (stage === "report") void loadReport();
    else setView(stage);
  }

  return (
    <div className="app-frame">
      <WindowTitleBar onClose={() => exitDialog.current?.showModal()} />
      <ExitConfirmation
        dialogRef={exitDialog}
        activity={
          running ? "Parser jobs are running."
          : scanStage ? "A rule scan is running."
          : updates.task && updates.task !== "check" ? "An update is in progress."
          : busy ? "Work is still in progress."
          : undefined
        }
      />
      <main className={"shell"+(showUpdates?" showing-updates":"")} {...(restarting?{inert:""}:{})}>
      <aside>
        <div className="brand">
          <div className="mark">
            <VampHuntLogo size={24} />
          </div>
          <div>
            <strong>VampHunt</strong>
            <span>Evidence into answers</span>
          </div>
        </div>
        <nav className="sidebar-nav" aria-label="Case navigation" onClickCapture={e=>{
          if((e.target as HTMLElement).closest("button:not(:disabled)"))setShowUpdates(false);
        }}>
          <WorkflowNav
            key={activeCase && restored ? activeCase.path : "new"}
            selected={view}
            completed={completed}
            running={running}
            validating={validating}
            parserMessage={parserError ?? progress.message}
            onSelect={selectStage}
          />
          <div className="nav-section-label tools-label">Tools</div>
          <div className="tool-links">
            <button
              disabled={!hasParsedRecords}
              title={!hasParsedRecords ? "Parse evidence before opening Event explorer" : undefined}
              className={view === "explorer" ? "active" : ""}
              aria-current={view === "explorer" ? "page" : undefined}
              onClick={() => setView("explorer")}
            >
              <Database size={16} aria-hidden="true" />
              Event explorer
              {!hasParsedRecords && <LockKeyhole size={13} aria-hidden="true" />}
            </button>
            <button
              disabled={!activeCase}
              title={activeCase ? "Scan or review leads" : "Open a case first"}
              className={view === "detections" ? "active" : ""}
              aria-current={view === "detections" ? "page" : undefined}
              onClick={() => setView("detections")}
            >
              {scanStage ? <LoaderCircle className="scan-spinner" size={16} aria-hidden="true" /> : <Radar size={16} aria-hidden="true" />}
              Rule matches
              {!activeCase && <LockKeyhole size={13} aria-hidden="true" />}
            </button>
          </div>
        </nav>
        <button className="updates-nav" aria-current={showUpdates?"page":undefined} onClick={()=>setShowUpdates(!showUpdates)}>
          <RefreshCw size={15} className={updates.task?"scan-spinner":""}/>Updates
          {updates.staged?<b>Restart</b>:updates.count>0?<b>{updates.count}</b>:updates.items.some(i=>i.status==="error")?<b>!</b>:null}
        </button>
        <button type="button" className={"parser-status"+(parserReady?"":" needs-parser")} title="Manage Vamparser in Updates" onClick={()=>setShowUpdates(true)}>
          {parserReady ? <Check size={14} /> : <X size={14} />}
          <strong>
            {parserReady
              ? "Vamparser ready"
              : updates.task==="vamparser"?"Installing Vamparser":updates.parser?.state==="invalid"?"Repair Vamparser":updates.parser?.state==="missing"?"Install Vamparser":updates.parserError?"Check Vamparser":"Checking Vamparser…"}
          </strong>
        </button>
      </aside>
      <section className="workspace" {...(showUpdates?{inert:""}:{})}>
        <header>
          <div>
            <small>INVESTIGATION</small>
            <h1>{activeCase ? activeCase.name : "Cases"}</h1>
            <p>
              {activeCase
                ? `${activeCase.id} · ${activeCase.examiner}`
                : "Create a case or continue where you stopped."}
            </p>
          </div>
          {activeCase ? (
            <button
              className="case-switch"
              disabled={busy}
              onClick={() => {
                currentCase.current = null;
                setActiveCase(null);
                setView("case");
              }}
            >
              Switch case
            </button>
          ) : (
            <span className="offline">LOCAL</span>
          )}
        </header>

        {!activeCase && (
          <section className="case-launcher">
            <div className="launcher-actions">
              <button onClick={() => setCaseAction("create")}>
                Create case
              </button>
              <button onClick={() => setCaseAction("open")}>
                Open case folder
              </button>
              <button onClick={() => setCaseAction("import")}>
                Import backup
              </button>
            </div>
            <section className="recent-cases">
              <small>RECENT CASES</small>
              {recentCases.length === 0 ? (
                <p>No recent cases on this computer.</p>
              ) : (
                recentCases.map((item) => (
                  <div className="recent-case-row" key={item.path}>
                    <button
                      className="recent-case-open"
                      disabled={busy}
                      onClick={() => openRecent(item)}
                    >
                      <span>
                        <strong>{item.name}</strong>
                        <small>
                          {item.id} · {item.examiner}
                        </small>
                      </span>
                      <code>{readablePath(item.path)}</code>
                    </button>
                    <button
                      type="button"
                      className="recent-case-delete"
                      disabled={busy}
                      aria-label={`Delete ${item.name}`}
                      onClick={() => requestCaseDeletion(item)}
                    >
                      <Trash2 size={14} />
                      Delete
                    </button>
                  </div>
                ))
              )}
            </section>
            {caseAction !== "none" && (
              <div className="case-dialog">
                <article className="case-picker">
                  <button
                    type="button"
                    className="dialog-close"
                    aria-label="Close"
                    title="Close"
                    onClick={() => setCaseAction("none")}
                  >
                    <X size={16} strokeWidth={1.5} />
                  </button>
                  {caseAction === "create" && (
                    <>
                      <label>CREATE CASE</label>
                      <input
                        autoFocus
                        placeholder="Case name"
                        value={caseName}
                        onChange={(e) => setCaseName(e.target.value)}
                      />
                      <input
                        placeholder="Examiner"
                        value={examiner}
                        onChange={(e) => setExaminer(e.target.value)}
                      />
                      <PathField
                        value={casesRoot}
                        onChange={setCasesRoot}
                        placeholder="Cases folder"
                        browseTitle="Choose cases folder"
                        disabled={busy}
                        onError={setMessage}
                      />
                      <button
                        disabled={busy || !caseName.trim() || !examiner.trim()}
                        onClick={createCase}
                      >
                        Create case
                      </button>
                    </>
                  )}
                  {caseAction === "open" && (
                    <>
                      <label>OPEN CASE FOLDER</label>
                      <PathField
                        autoFocus
                        placeholder="Folder containing case.json"
                        value={openPath}
                        onChange={setOpenPath}
                        browseTitle="Choose case folder"
                        disabled={busy}
                        onError={setMessage}
                      />
                      <button
                        disabled={busy || !openPath.trim()}
                        onClick={openCase}
                      >
                        Open case
                      </button>
                    </>
                  )}
                  {caseAction === "import" && (
                    <>
                      <label>IMPORT CASE BACKUP</label>
                      <PathField
                        autoFocus
                        placeholder="Path to .vhcase backup"
                        value={importPath}
                        onChange={setImportPath}
                        browseTitle="Choose case backup"
                        directory={false}
                        extensions={["vhcase"]}
                        disabled={busy}
                        onError={setMessage}
                      />
                      <PathField
                        value={casesRoot}
                        onChange={setCasesRoot}
                        placeholder="Cases folder"
                        browseTitle="Choose cases folder"
                        disabled={busy}
                        onError={setMessage}
                      />
                      <button
                        disabled={busy || !importPath.trim()}
                        onClick={importCase}
                      >
                        Verify and import
                      </button>
                    </>
                  )}
                </article>
              </div>
            )}
            {caseToDelete && (
              <div className="case-dialog">
                <article className="case-picker delete-case-dialog">
                  <button
                    type="button"
                    className="dialog-close"
                    aria-label="Close"
                    title="Close"
                    disabled={busy}
                    onClick={cancelCaseDeletion}
                  >
                    <X size={16} strokeWidth={1.5} />
                  </button>
                  <label>DELETE CASE</label>
                  <h2>{caseToDelete.name}</h2>
                  <p>
                    This permanently deletes the case folder and everything
                    inside it, including evidence, parser output, findings,
                    and reports.
                  </p>
                  <code className="delete-case-path">
                    {readablePath(caseToDelete.path)}
                  </code>
                  {deleteError && <p className="delete-case-error">{deleteError}</p>}
                  <div className="delete-case-actions">
                    <button
                      type="button"
                      className="delete-cancel"
                      disabled={busy}
                      onClick={cancelCaseDeletion}
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      className="delete-confirm"
                      disabled={busy}
                      onClick={() => void deleteCase()}
                    >
                      <Trash2 size={15} />
                      {busy ? "Deleting…" : "Delete case"}
                    </button>
                  </div>
                </article>
              </div>
            )}
          </section>
        )}

        {activeCase && view === "case" && (
          <>
            <section className="results">
              <div className="result-summary">
                <div>
                  <small>CASE ID</small>
                  <strong className="text-stat">{activeCase.id}</strong>
                </div>
                <div>
                  <small>EXAMINER</small>
                  <strong className="text-stat">{activeCase.examiner}</strong>
                </div>
                <div>
                  <small>NORMALIZED EVENTS</small>
                  <strong>{overview?.events.toLocaleString() ?? "-"}</strong>
                </div>
                <div>
                  <small>ENTITIES</small>
                  <strong>{overview?.entities.toLocaleString() ?? "-"}</strong>
                </div>
              </div>
              <div className="case-location">{readablePath(activeCase.path)}</div>
            </section>
            <section className="case-picker backup-panel">
              <label>CASE BACKUP</label>
              <p>
                Creates one verified .vhcase file containing the case, evidence,
                parser output, findings, reports, and audit records.
              </p>
              <div>
                <PathField
                  value={backupDirectory}
                  onChange={setBackupDirectory}
                  placeholder="Existing backup directory"
                  browseTitle="Choose backup folder"
                  disabled={busy}
                  onError={setMessage}
                />
                <button disabled={busy} onClick={backupCase}>
                  Create backup
                </button>
              </div>
            </section>
          </>
        )}
        {activeCase && view === "evidence" && (
          <>
            <section className="case-picker">
              <label>COLLECTED EVIDENCE DIRECTORY</label>
              <div>
                <PathField
                  value={evidencePath}
                  placeholder="Folder containing collected artifacts"
                  onChange={changeEvidencePath}
                  browseTitle="Choose collected evidence folder"
                  disabled={busy}
                  onError={setMessage}
                />
                <button disabled={busy || !evidencePath.trim()} onClick={discover}>
                  {reviewingSavedEvidence ? "Refresh inventory" : "Import and discover"}
                </button>
                {inventory && inventory.artifacts.length > 0 && (
                  <button disabled={busy || !parserReady} title={parserReady?undefined:"Restore Vamparser in Updates"} onClick={parseDiscovered}>
                    Parse discovered
                  </button>
                )}
              </div>
              {!parserReady && (updates.parser || updates.parserError) && <p>Parsing requires Vamparser. <button className="parser-hint" onClick={()=>setShowUpdates(true)}>Open Updates</button></p>}
              {reviewingSavedEvidence && (
                <p>
                  {inventory
                    ? "This list reflects the last successful discovery. Parsing requires access to the evidence files."
                    : "No artifact list was saved. Refresh the inventory only if you need to run another parser."}
                </p>
              )}
              <p>{readablePath(message)}</p>
            </section>
            {inventory && (
              <section className="results">
                <div className="result-summary evidence-summary">
                  <div>
                    <small>EVIDENCE OS</small>
                    <strong>
                      {preview?.path === evidencePath
                        ? preview.profile.system
                        : lastScan?.path === evidencePath
                          ? lastScan.result.profile.system
                          : inventory.profile?.checked ? inventory.profile.system : "Unchecked"}
                    </strong>
                  </div>
                  <div>
                    <small>FILES SCANNED</small>
                    <strong>{inventory.files.toLocaleString()}</strong>
                  </div>
                  <div>
                    <small>SOURCE SIZE</small>
                    <strong>{humanSize(inventory.bytes)}</strong>
                  </div>
                  <div>
                    <small>SUPPORTED</small>
                    <strong>
                      {inventory.artifacts.length.toLocaleString()}
                    </strong>
                  </div>
                  <div>
                    <small>ARTIFACT TYPES</small>
                    <strong>{Object.keys(inventory.detected).length}</strong>
                  </div>
                </div>
                <div className="artifact-table">
                  <div className="artifact-row head">
                    <span>ARTIFACT</span>
                    <span>TYPE</span>
                    <span>SIZE</span>
                    <span>ACTION</span>
                  </div>
                  {inventory.artifacts.slice(0, 500).map((item, index) => (
                    <div className="artifact-row" key={`${item.path}-${index}`}>
                      <span title={readablePath(item.path)}>
                        {readablePath(item.path)}
                      </span>
                      <span>{item.kind}</span>
                      <span>{humanSize(item.size)}</span>
                      <button
                        disabled={busy || !item.parser || !parserReady}
                        title={parserReady?undefined:"Restore Vamparser in Updates"}
                        onClick={() => runParser(item)}
                      >
                        <Play size={13} />
                        Parse
                      </button>
                    </div>
                  ))}
                </div>
              </section>
            )}
          </>
        )}
        {activeCase && view === "jobs" && (
          <section className="results jobs-view">
            <div className="jobs-heading">
              <div>
                <small>PARSER JOBS</small>
                <h2>Processing history</h2>
                {running && (
                  <div className="load-status" role="status">
                    <LoaderCircle size={14} />
                    {activeJob?.message || "Preparing parser job…"}
                  </div>
                )}
              </div>
              {activeJobId && (
                <button className="stop-job" onClick={cancelActiveJob}>
                  <Square size={13} />
                  Stop current job
                </button>
              )}
            </div>
            {jobs.length === 0 ? (
              <p className="empty-state">
                No parser jobs have been run for this case.
              </p>
            ) : (
              <div className="job-list">
                {jobs.map((job) => (
                  <article key={job.job_id}>
                    <span className={`job-state ${job.status}`}>
                      {job.status.replace("_", " ")}
                    </span>
                    <div>
                      <strong>{job.parser}</strong>
                      <p>{job.message}</p>
                      <small>
                        {job.phase} ·{" "}
                        <UtcTime value={job.started_utc} />
                        {job.normalized_events
                          ? ` · ${job.normalized_events.toLocaleString()} events`
                          : ""}
                      </small>
                    </div>
                    <code title={readablePath(job.output ?? job.input)}>
                      {readablePath(job.output ?? job.input)}
                    </code>
                  </article>
                ))}
              </div>
            )}
          </section>
        )}
        {activeCase && view === "detections" && (
          <RuleMatches
            key={activeCase.path}
            casePath={activeCase.path}
            lastFilter={lastLeadFilter}
            scanStage={scanStage}
            revision={scanRevision+updates.revision}
            evidencePath={readablePath(scanPath)}
            unavailable={evidence?.available === false}
            refreshNeeded={reviewingSavedEvidence && !evidence}
            onEvidence={() => selectStage("evidence")}
            busy={busy || running}
            scanError={scanError}
            previewing={previewing}
            onPreview={previewSystem}
            profile={
              preview?.path === scanPath ? preview.profile
              : lastScan?.path === scanPath ? lastScan.result.profile
              : inventory?.profile?.checked ? inventory.profile
              : undefined
            }
            lastScan={lastScan?.path === scanPath ? lastScan.result : undefined}
            allYara={allYara}
            onAllYara={setAllYara}
            onScan={runDetections}
          />
        )}
        {activeCase && view === "explorer" && (
          <section
            className={`explorer-layout ${sourceRecord ? "with-source" : ""}`}
            style={{ "--event-size": `${eventTextSize}px` } as React.CSSProperties}
          >
            <section className="explorer-workbench">
              <div className="explorer-commandbar">
                <div className="event-search-field">
                  <Search size={15} />
                  <input
                    placeholder="Search across every normalized field"
                    aria-label="Search events"
                    value={eventFilter.search}
                    onChange={(event) =>
                      setEventFilter({
                        ...eventFilter,
                        search: event.target.value,
                      })
                    }
                    onKeyDown={(event) => {
                      if (event.key === "Enter")
                        applyEventFilter({ ...eventFilter, page: 0 });
                    }}
                  />
                  <kbd>Enter</kbd>
                </div>
                <button
                  className="event-search-button"
                  onClick={() => applyEventFilter({ ...eventFilter, page: 0 })}
                >
                  Search
                </button>
                <button
                  className={`filter-toggle ${showFilters ? "active" : ""}`}
                  aria-expanded={showFilters}
                  onClick={() => setShowFilters((value) => !value)}
                >
                  <SlidersHorizontal size={14} />
                  Filters
                  {activeEventFilterCount > 0 && (
                    <span>{activeEventFilterCount}</span>
                  )}
                </button>
                <div className="event-command-meta">
                  <b>{loadingEvents && eventPage === emptyPage ? "…" : eventPage.total.toLocaleString()}</b>
                  <span>normalized records</span>
                </div>
              </div>

              {showFilters && (
                <div className="filter-workbench">
                  {loadingOptions && (
                    <div className="load-status" role="status">
                      <LoaderCircle size={13} /> Loading filter choices…
                    </div>
                  )}
                  {optionError && <div className="load-status" role="alert">{optionError}</div>}
                  <div className="filter-grid">
                    <div className="filter-field">
                      <label>Artifact type</label>
                      <MultiFilter
                        label="Any artifact"
                        options={filterOptions.artifact_types}
                        selected={eventFilter.artifact_type}
                        onChange={(artifact_type) =>
                          setEventFilter({ ...eventFilter, artifact_type })
                        }
                      />
                    </div>
                    <div className="filter-field">
                      <label>Event type</label>
                      <MultiFilter
                        label="Any event"
                        options={filterOptions.event_types}
                        selected={eventFilter.event_type}
                        onChange={(event_type) =>
                          setEventFilter({ ...eventFilter, event_type })
                        }
                      />
                    </div>
                    <div className="filter-field">
                      <label>Host</label>
                      <MultiFilter
                        label="Any host"
                        options={filterOptions.hosts}
                        selected={eventFilter.host}
                        onChange={(host) =>
                          setEventFilter({ ...eventFilter, host })
                        }
                      />
                    </div>
                    <div className="filter-field">
                      <label>User</label>
                      <MultiFilter
                        label="Any user"
                        options={filterOptions.users}
                        selected={eventFilter.user}
                        onChange={(user) =>
                          setEventFilter({ ...eventFilter, user })
                        }
                      />
                    </div>
                    <label className="filter-field date-filter">
                      <span>From UTC</span>
                      <input
                        type="datetime-local"
                        value={eventFilter.from_utc}
                        onChange={(event) =>
                          setEventFilter({
                            ...eventFilter,
                            from_utc: event.target.value,
                          })
                        }
                      />
                    </label>
                    <label className="filter-field date-filter">
                      <span>To UTC</span>
                      <input
                        type="datetime-local"
                        value={eventFilter.to_utc}
                        onChange={(event) =>
                          setEventFilter({
                            ...eventFilter,
                            to_utc: event.target.value,
                          })
                        }
                      />
                    </label>
                  </div>

                  <div className="filter-footer">
                    <details className="column-config">
                      <summary>
                        <Rows3 size={14} />
                        Columns
                        <span>{visibleColumns.length} visible</span>
                      </summary>
                      <div className="column-picks">
                        {[
                          "time",
                          "type",
                          "host",
                          "user",
                          "process",
                          "path",
                          "summary",
                          "source",
                        ].map((column) => (
                          <label key={column}>
                            <input
                              type="checkbox"
                              checked={visibleColumns.includes(column)}
                              onChange={() => toggleColumn(column)}
                            />
                            {column}
                          </label>
                        ))}
                      </div>
                    </details>
                    <div className="filter-actions">
                      <button
                        className="clear-filter"
                        onClick={() => {
                          const clean = {
                            search: "",
                            artifact_type: [],
                            event_type: [],
                            host: [],
                            user: [],
                            from_utc: "",
                            to_utc: "",
                            page: 0,
                            page_size: eventFilter.page_size,
                          };
                          applyEventFilter(clean);
                        }}
                      >
                        Clear all
                      </button>
                      <button
                        className="apply-filter"
                        onClick={() =>
                          applyEventFilter({ ...eventFilter, page: 0 })
                        }
                      >
                        Apply filters
                      </button>
                    </div>
                  </div>
                </div>
              )}

              <div className="event-context-strip">
                <div className="event-view-stats">
                  {loadingEvents ? (
                    <div className="load-status" role="status">
                      <LoaderCircle size={14} />
                      {events.length ? "Updating results…" : "Loading events…"}
                      <button onClick={() => {
                        stopSearch();
                        setEventFilter(lastFilter.current);
                      }}>Stop search</button>
                    </div>
                  ) : eventError ? (
                    <div className="load-status" role="alert">{eventError}</div>
                  ) : (
                    <>
                      <span>
                        Showing <b>{events.length.toLocaleString()}</b> rows
                      </span>
                      <i />
                      <span>
                        Page <b>{eventPage.page + 1}</b> of{" "}
                        <b>
                          {Math.max(1, Math.ceil(eventPage.total / eventPage.page_size)).toLocaleString()}
                        </b>
                      </span>
                      {selectedEvents.length > 0 && (
                        <>
                          <i />
                          <span className="selected-count">
                            <b>{selectedEvents.length}</b> selected for findings
                          </span>
                        </>
                      )}
                    </>
                  )}
                </div>
                <div className="event-display-controls">
                  <EventTextSize value={eventTextSize} onChange={setEventTextSize} />
                  <div className="density-control" role="group" aria-label="Row density">
                    <button
                      aria-pressed={eventDensity === "compact"}
                      onClick={() => setEventDensity("compact")}
                    >
                      Compact
                    </button>
                    <button
                      aria-pressed={eventDensity === "comfortable"}
                      onClick={() => setEventDensity("comfortable")}
                    >
                      Comfortable
                    </button>
                  </div>
                </div>
              </div>

              <EventTable
                events={events}
                selectedEvents={selectedEvents}
                visibleColumns={visibleColumns}
                eventDensity={eventDensity}
                textSize={eventTextSize}
                toggleEvent={toggleEvent}
                inspectEvent={inspectEvent}
              />

              <div className="pager">
                <label className="page-size-control">
                  Rows
                  <select
                    value={eventFilter.page_size}
                    onChange={(event) =>
                      applyEventFilter({
                        ...eventFilter,
                        page: 0,
                        page_size: Number(event.target.value),
                      })
                    }
                  >
                    <option value={50}>50</option>
                    <option value={100}>100</option>
                    <option value={250}>250</option>
                    <option value={500}>500</option>
                  </select>
                </label>
                <span>
                  {(eventPage.total ? eventPage.page * eventPage.page_size + 1 : 0).toLocaleString()}–
                  {Math.min(
                    (eventPage.page + 1) * eventPage.page_size,
                    eventPage.total,
                  ).toLocaleString()}{" "}
                  of {eventPage.total.toLocaleString()}
                </span>
                <button
                  disabled={loadingEvents || eventPage.page === 0}
                  onClick={() =>
                    applyEventFilter({
                      ...lastFilter.current,
                      page: eventPage.page - 1,
                    })
                  }
                >
                  <ChevronLeft size={14} />
                  Previous
                </button>
                <button
                  disabled={
                    loadingEvents || (eventPage.page + 1) * eventPage.page_size >=
                    eventPage.total
                  }
                  onClick={() =>
                    applyEventFilter({
                      ...lastFilter.current,
                      page: eventPage.page + 1,
                    })
                  }
                >
                  Next
                  <ChevronRight size={14} />
                </button>
              </div>
            </section>

            {sourceRecord && (
              <aside className="source-panel source-panel-modern">
                <div className="source-panel-head">
                  <div>
                    <small>PARSER RECORD</small>
                    <h3>{sourceRecord.table}</h3>
                  </div>
                  <button
                    className="source-time-toggle"
                    aria-pressed={originalTimes}
                    onClick={() => setOriginalTimes(!originalTimes)}
                  >
                    Original times
                  </button>
                  <button
                    aria-label="Close source record"
                    onClick={() => {
                      sourceRequest.current++;
                      setSourceRecord(null);
                    }}
                  >
                    <X size={15} />
                  </button>
                </div>
                <div className="source-reference">
                  <span>Row reference</span>
                  <code>{sourceRecord.row_reference}</code>
                </div>
                <div className="source-reference">
                  <span>Database</span>
                  <code>{readablePath(sourceRecord.database)}</code>
                </div>
                <dl>
                  {Object.entries(sourceRecord.fields).map(([key, value]) => {
                    const text =
                      value === null ? "NULL"
                      : typeof value === "object" ? JSON.stringify(value)
                      : String(value);
                    return (
                      <div key={key}>
                        <dt>{key}</dt>
                        <dd>{originalTimes ? text : <UtcText text={text} />}</dd>
                      </div>
                    );
                  })}
                </dl>
              </aside>
            )}
          </section>
        )}
        {activeCase && view === "connections" && (
          <section className="graph-workspace">
            <div className="graph-context-bar">
              <div>
                <strong>Relationship map</strong>
                <span>
                  {relationships ? `${relationships.length.toLocaleString()} relationships loaded` : "Loading relationships…"}
                  {overview
                    ? ` · ${overview.entities.toLocaleString()} entities in case`
                    : ""}
                </span>
              </div>
              <span>
                Drag to pan · wheel to zoom · click a node to isolate context
              </span>
            </div>
            <section className="graph-results">
              {edgeError ? (
                <div className="graph-loading" role="alert">{edgeError}</div>
              ) : !relationships ? (
                <div className="graph-loading" role="status">Loading relationships…</div>
              ) : !relationships.length ? (
                <div className="graph-loading">
                  No relationships found. Parse evidence linking a user to a host
                  or a process to a path to unlock Report.
                </div>
              ) : (
                <Suspense fallback={<div className="graph-loading">Building graph…</div>}>
                  <GraphView relationships={relationships} snapshot={graphState} initial={graphResume.current} />
                </Suspense>
              )}
            </section>
          </section>
        )}
        {activeCase && view === "report" && (
          <section className="report-workspace">
            <div className="report-tabs" role="tablist" aria-label="Report workspace">
              <button
                type="button"
                role="tab"
                aria-selected={reportTab === "findings"}
                className={reportTab === "findings" ? "active" : ""}
                onClick={() => setReportTab("findings")}
              >
                Manual findings
                <span>{findings.length}</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={reportTab === "build"}
                className={reportTab === "build" ? "active" : ""}
                onClick={() => setReportTab("build")}
              >
                Build report
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={reportTab === "generated"}
                className={reportTab === "generated" ? "active" : ""}
                onClick={() => {
                  setReportTab("generated");
                  void refreshGeneratedReports();
                }}
              >
                Generated reports
                <span>{generatedReports.length}</span>
              </button>
            </div>

            {reportTab === "findings" && (
              <section className="report-tab-panel manual-findings-panel" role="tabpanel">
                <div className="inner-panel-heading">
                  <div>
                    <small>MANUAL FINDINGS</small>
                    <h2>Analyst-reviewed findings</h2>
                    <p>
                      Select supporting records in Event explorer, then document
                      the conclusion here.
                    </p>
                  </div>
                </div>
                <section className="findings-grid">
                  <article className="case-picker">
                    <label>
                      NEW FINDING · {selectedEvents.length} SUPPORTING EVENTS
                    </label>
                    <input
                      placeholder="Finding title"
                      value={findingTitle}
                      onChange={(e) => setFindingTitle(e.target.value)}
                    />
                    <select
                      value={findingSeverity}
                      onChange={(e) => setFindingSeverity(e.target.value)}
                    >
                      <option>Low</option>
                      <option>Medium</option>
                      <option>High</option>
                      <option>Critical</option>
                    </select>
                    <textarea
                      placeholder="Analyst notes"
                      value={findingNotes}
                      onChange={(e) => setFindingNotes(e.target.value)}
                    />
                    <button
                      disabled={
                        busy || !findingTitle.trim() || selectedEvents.length === 0
                      }
                      onClick={createFinding}
                    >
                      Create finding
                    </button>
                  </article>
                  <section className="results finding-list">
                    {findings.length === 0 ? (
                      <div className="report-empty-state">
                        No manual findings have been created for this case.
                      </div>
                    ) : (
                      findings.map((finding) => (
                        <article key={finding.id}>
                          <span
                            className={`severity ${finding.severity.toLowerCase()}`}
                          >
                            {finding.severity}
                          </span>
                          <div>
                            <strong>{finding.title}</strong>
                            <p>{finding.notes}</p>
                            <small>
                              {finding.status} · {finding.evidence_count} supporting
                              events
                            </small>
                            <div className="review-actions">
                              {finding.status !== "Confirmed" && (
                                <button
                                  onClick={() =>
                                    setFindingStatus(finding.id, "Confirmed")
                                  }
                                >
                                  Confirm
                                </button>
                              )}
                              {finding.status !== "Closed" && (
                                <button
                                  onClick={() =>
                                    setFindingStatus(finding.id, "Closed")
                                  }
                                >
                                  Close
                                </button>
                              )}
                            </div>
                          </div>
                        </article>
                      ))
                    )}
                  </section>
                </section>
              </section>
            )}

            {reportTab === "build" && (
              <section className="report-tab-panel report-builder" role="tabpanel">
                <div className="report-top">
                  <div>
                    <small>REPORT CONTENT</small>
                    <h2>Choose what to include</h2>
                    <p>
                      Selected rule matches include saved evidence, original engine
                      output and source paths. Review the file before sharing.
                    </p>
                  </div>
                  <div>
                    <button disabled={busy} onClick={exportTimeline}>
                      Export event CSV
                    </button>
                    <button
                      disabled={busy || includedReportItems === 0 || (includeReportLeads && !leadCounts)}
                      onClick={generateReport}
                    >
                      Generate HTML report
                    </button>
                  </div>
                </div>

                <section className="report-filter-card">
                  <div className="report-filter-group">
                    <div className="report-filter-copy">
                      <small>RESULT TYPES</small>
                      <strong>Include in report</strong>
                    </div>
                    <div className="report-type-options">
                      <button
                        type="button"
                        aria-pressed={includeReportFindings}
                        className={includeReportFindings ? "selected" : ""}
                        onClick={() => setIncludeReportFindings((value) => !value)}
                      >
                        <span><strong>Manual findings</strong><small>{findings.length} available</small></span>
                        <b>{includeReportFindings ? "Included" : "Excluded"}</b>
                      </button>
                      <button
                        type="button"
                        aria-pressed={includeReportLeads}
                        className={includeReportLeads ? "selected" : ""}
                        onClick={() => setIncludeReportLeads((value) => !value)}
                      >
                        <span><strong>Rule matches</strong><small>
                          {leadCounts ? `${leadCounts.total.toLocaleString()} available` : countError ? "Count unavailable" : "Counting matches…"}
                        </small></span>
                        <b>{includeReportLeads ? "Included" : "Excluded"}</b>
                      </button>
                    </div>
                  </div>

                  <div className="report-filter-group">
                    <div className="report-filter-copy">
                      <small>SEVERITY</small>
                      <strong>Choose severity levels</strong>
                    </div>
                    <div className="report-severity-options">
                      {reportSeverityOptions.filter(level => level !== "Unknown" || reportSeverityCounts[level]).map((severity) => (
                        <button
                          type="button"
                          key={severity}
                          aria-pressed={reportSeverities.includes(severity)}
                          className={
                            reportSeverities.includes(severity) ? "selected" : ""
                          }
                          onClick={() => toggleReportSeverity(severity)}
                        >
                          <span className={`severity ${severity.toLowerCase()}`}>
                            {severity}
                          </span>
                          <strong>
                            {reportSeverityCounts[severity] ?? 0} available
                          </strong>
                        </button>
                      ))}
                    </div>
                  </div>

                  {countError && <p className="load-status" role="alert">{countError}</p>}
                  <div className="report-selection-summary">
                    <div>
                      <strong>{includedReportItems.toLocaleString()}</strong>
                      <span>items included</span>
                    </div>
                    <div>
                      <strong>{excludedReportItems.toLocaleString()}</strong>
                      <span>items excluded</span>
                    </div>
                    <p>
                      {includedReportFindings.toLocaleString()} findings ·{" "}
                      {includedReportLeads.toLocaleString()} rule matches
                    </p>
                  </div>
                </section>
              </section>
            )}

            {reportTab === "generated" && (
              <section className="report-tab-panel generated-reports-panel" role="tabpanel">
                <div className="inner-panel-heading">
                  <div>
                    <small>GENERATED REPORTS</small>
                    <h2>Saved report files</h2>
                    <p>HTML reports and timeline CSV exports stored in this case.</p>
                  </div>
                  <button disabled={busy} onClick={() => void refreshGeneratedReports()}>
                    Refresh
                  </button>
                </div>
                <div className="generated-report-list">
                  {generatedReports.length === 0 ? (
                    <div className="report-empty-state">
                      No reports have been generated for this case.
                    </div>
                  ) : (
                    generatedReports.map((item) => (
                      <article key={item.path}>
                        <div className="report-file-icon"><FileText size={18} /></div>
                        <div className="report-file-details">
                          <strong>{item.name}</strong>
                          <small>
                            {item.kind} · {humanSize(item.bytes)} · <UtcTime value={item.modified_utc} />
                          </small>
                          <code title={readablePath(item.path)}>
                            {readablePath(item.path)}
                          </code>
                        </div>
                        <div className="generated-report-actions">
                          <button
                            disabled={busy}
                            onClick={() => void openGeneratedReport(item)}
                          >
                            <ExternalLink size={14} /> Open
                          </button>
                          <button
                            disabled={busy}
                            onClick={() => void revealGeneratedReport(item)}
                          >
                            <FolderOpen size={14} /> Show in Explorer
                          </button>
                          <button
                            className="delete-report"
                            disabled={busy}
                            onClick={() => requestReportDeletion(item)}
                          >
                            <Trash2 size={14} /> Delete
                          </button>
                        </div>
                      </article>
                    ))
                  )}
                </div>
              </section>
            )}

            {reportToDelete && (
              <div className="case-dialog">
                <article className="case-picker delete-case-dialog delete-report-dialog">
                  <button
                    type="button"
                    className="dialog-close"
                    aria-label="Close"
                    title="Close"
                    disabled={busy}
                    onClick={cancelReportDeletion}
                  >
                    <X size={16} strokeWidth={1.5} />
                  </button>
                  <label>DELETE GENERATED FILE</label>
                  <h2>{reportToDelete.name}</h2>
                  <p>
                    This permanently deletes the selected file from this case's
                    REPORTS folder.
                  </p>
                  <code className="delete-case-path">
                    {readablePath(reportToDelete.path)}
                  </code>
                  {reportDeleteError && (
                    <p className="delete-case-error">{reportDeleteError}</p>
                  )}
                  <div className="delete-case-actions">
                    <button
                      type="button"
                      className="delete-cancel"
                      disabled={busy}
                      onClick={cancelReportDeletion}
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      className="delete-confirm"
                      disabled={busy}
                      onClick={() => void deleteGeneratedReport()}
                    >
                      <Trash2 size={15} />
                      {busy ? "Deleting…" : "Delete file"}
                    </button>
                  </div>
                </article>
              </div>
            )}
          </section>
        )}
        <div className="status-line">
          {activeJob?.status === "running" && view !== "jobs"
            ? `${activeJob.parser} · ${activeJob.message}`
            : readablePath(message)}
        </div>
      </section>
        {showUpdates&&<Updates model={updates} blocked={busy||running} onRestart={()=>void restartUpdate()} onClose={()=>setShowUpdates(false)}/>}
      </main>
        {restarting&&<div className="resume-cover" role="status"><LoaderCircle size={18} className="scan-spinner"/>Restoring your workspace…</div>}
    </div>
  );
}

createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);

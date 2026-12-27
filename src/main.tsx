import React, { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import { Channel, invoke } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { pickPath } from "./PathPicker";
import {
  ChevronLeft,
  ChevronRight,
  Database,
  Check,
  ExternalLink,
  FileText,
  FileStack,
  FolderSearch,
  ScanLine,
  SquareTerminal,
  FileClock,
  Eye,
  FolderOpen,
  HardDrive,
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
import "./Polish.css";
import { ArrowLeftToLine, ArrowRightFromLine, Download, Clock3 } from "lucide-react";
import { Feedback, OptionSwitch, type Tone, type Notice } from "./Feedback";
import { discoveryNotice, imageHint, importFailure, savedInventoryNotice } from "./evidenceFeedback";
import { LinuxContext, type HostContext } from "./LinuxContext";
import { ExitConfirmation } from "./ExitConfirmation";
import { type Artifact, parserApplies, parserInputs, matchingArtifacts } from "./artifacts";
import { UtcText, UtcTime } from "./UtcTime";
import { RecordDetails } from "./RecordDetails";
import { heading, eventLabel } from "./recordFields";
import { MftDetails } from "./MftDetails";
import { isMft, type MftDetail } from "./mft";
import { Updates, useUpdates } from "./Updates";
import { WorkflowNav } from "./WorkflowNav";
import { ImageExplorer, imageExtensions } from "./ImageExplorer";
import {
  RuleMatches,
  type EvidenceProfile,
  type LeadCounts,
  type LeadFilter,
  type ScanScope,
} from "./RuleMatches";
import { EventTable, type CellFilter, columnLabels, type TimelineEvent } from "./EventTable";
import { defaultEventTextSize, EventTextSize, eventTextSizes } from "./EventTextSize";
import {
  batchJobId,
  evidenceKey,
  parserProgress,
  restoredProgress,
  retryJobId,
  workflowProgress,
  type Stage,
  type View,
} from "./workflow";
const ScriptLab = lazy(() => import("./ScriptLab"));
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
type ImageProgress = { stage: "inspect" | "verify" | "hash" | "extract" | "recover" | "free"; bytes: number; total: number; files: number; checked?: number };

function imageProgressText(p: ImageProgress) {
  if (p.stage === "inspect") return "Checking the disk layout…";
  if (p.stage === "hash" || p.stage === "verify") {
    return `${p.stage === "verify" ? "Verifying EWF media" : "Hashing source files"} · ${humanSize(p.bytes)} of ${humanSize(p.total)}`;
  }
  const [action, unit] = p.stage === "recover" ? ["Recovering deleted files", "deleted records"]
    : p.stage === "free" ? ["Reading unallocated space", "chunks"] : ["Extracting files", "entries"];
  const checked = p.checked ? ` · ${p.checked.toLocaleString()} ${unit} checked on this volume` : "";
  return `${action}${checked} · ${p.files.toLocaleString()} files saved in total · ${humanSize(p.bytes)}`;
}
type RecoveryCoverage = {
  requested: { deleted: boolean; unallocated: boolean };
  deleted_files: number; metadata_only: number; free_bytes: number;
  chunks: number; carved: number; warnings: string[];
};
type DiskImage = {
  artifacts_only?:boolean; deferred_files?:number;
  source: string; sha256: string; format: string; layout: string; imported_utc: string;
  source_bytes: number; virtual_bytes: number; directory: string;
  parts?: { name: string; role: string; bytes: number; sha256: string }[];
  verification?: { media_sha256: string; embedded_match: boolean | null; acquisition_errors: number };
  volumes: { label?: string; folder: string; filesystem: string; offset: number; files: number; skipped: number; issue?: string; recovery?: RecoveryCoverage }[];
};
type Inventory = {
  disk_image?: DiskImage;
  linux_context?: HostContext[];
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
function detectedSystem(inventory?: Inventory | null) {
  return inventory?.profile?.checked ? inventory.profile.system : undefined;
}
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
  sort?: string;
  ascending?: boolean;
  cells?: CellFilter[];
  lead?: number;
  edge?: Relationship;
  context?: string;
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
  mft?: MftDetail;
  review?: {
    confidence: string;
    reason: string;
    details: string[];
    activity?: { label: string; confidence: string; time: string }[];
    links: { event_id: number; role: string; summary: string }[];
  };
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
type BatchMeter = {start:number;total:number;index:number;name:string;errors:number};
function BatchProgress({meter}: {meter:BatchMeter}) {
  const [,tick]=useState(0);
  useEffect(()=>{const id=setInterval(()=>tick(i=>i+1),1000);return ()=>clearInterval(id)},[]);
  const elapsed=(performance.now()-meter.start)/1000;
  const duration=(seconds:number)=>Math.floor(seconds/60)+"m "+Math.floor(seconds%60)+"s";
  const remaining=meter.index ? Math.max(0, elapsed/meter.index*(meter.total-meter.index)) : 0;
  return <div className="batch-progress">
    <strong>{meter.index+1} of {meter.total} · {meter.name}</strong>
    <span>{duration(elapsed)} elapsed{meter.index>=2 && remaining>0 ? " · About "+duration(remaining)+" left":""}
      {meter.errors>0 && " · "+meter.errors+" failed"}</span>
    <progress aria-label="Jobs finished" max={meter.total} value={meter.index}/>
  </div>
}
function parserAdvice(message:string) {
  if (/denied|permission|locked|sharing violation/i.test(message)) return "Check read access and close any program locking the file.";
  if (/no space|disk full|space on the disk/i.test(message)) return "Free space on the case drive before retrying.";
  if (/not found|cannot find|missing file/i.test(message)) return "Reconnect the evidence drive and refresh the inventory.";
  if (/corrupt|truncat|invalid format/i.test(message)) return "Check the source file against the original collection.";
  return "Check the input path and the parser message before retrying.";
}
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

function ImageDetails({ image }: { image: DiskImage }) {
  const skipped = image.volumes.reduce((total, v) => total + v.skipped, 0);
  const excluded = image.volumes.filter((v) => v.issue).length;
  const incomplete = image.volumes.some((v) => v.recovery?.warnings.length);
  const parts = image.parts ?? [];
  const verified = image.verification;
  const [partPage, setPartPage] = useState(0);
  const page = Math.min(partPage, Math.max(0, Math.ceil(parts.length / 8) - 1));
  return (
    <details className="image-details">
      <summary>
        <HardDrive size={15} />
        <strong>{image.source.split(/[\\/]/).pop()}</strong>
        <span>{image.format} · {image.layout}</span>
        {image.artifacts_only && <span>Compact import · {(image.deferred_files??0).toLocaleString()} {image.deferred_files===1?"file":"files"} left on disk</span>}
        {parts.length > 1 && <span>{parts.length.toLocaleString()} source files</span>}
        {verified && verified.acquisition_errors > 0 && <em>{verified.acquisition_errors.toLocaleString()} sectors unreadable at acquisition</em>}
        {incomplete && <em>Recovery incomplete</em>}
        {(excluded > 0 || skipped > 0) && <em>
          {[excluded ? `${excluded} ${excluded === 1 ? "volume" : "volumes"} skipped` : "", skipped ? `${skipped.toLocaleString()} ${skipped === 1 ? "entry" : "entries"} skipped` : ""].filter(Boolean).join(" · ")}
        </em>}
        <ChevronRight size={14} />
      </summary>
      <p>{image.source} · {humanSize(image.source_bytes)} on disk · {humanSize(image.virtual_bytes)} virtual · <UtcTime value={image.imported_utc}/></p>
      {verified && <section className="media-check">
        <Feedback compact tone={verified.embedded_match == null ? "info" : verified.embedded_match ? "success" : "error"}>
          {verified.embedded_match == null ? "No acquisition hash stored" : verified.embedded_match ? "Acquisition hashes matched" : "Acquisition hash mismatch"}
        </Feedback>
        <code>Media SHA-256 {verified.media_sha256}</code>
      </section>}
      {parts.length < 2 ? <code>File SHA-256 {image.sha256}</code> : <details className="disk-parts">
        <summary><ChevronRight size={14} />Source files and hashes</summary>
        {parts.slice(page * 8, page * 8 + 8).map(part => <section key={part.name}>
          <strong>{part.name}</strong> · {part.role} · {humanSize(part.bytes)}
          <code>SHA-256 {part.sha256}</code>
        </section>)}
        {parts.length > 8 && <nav aria-label="Image source files">
          <button disabled={!page} onClick={() => setPartPage(page - 1)}>Previous</button>
          {page + 1} of {Math.ceil(parts.length / 8)}
          <button disabled={(page + 1) * 8 >= parts.length} onClick={() => setPartPage(page + 1)}>Next</button>
        </nav>}
      </details>}
      {image.volumes.map((v) => <div key={v.folder}>
        <strong>{v.folder}</strong><span>{v.filesystem}{v.label && " · " + v.label}</span>
        <span>Byte offset {v.offset.toLocaleString()}</span>
        <span className={v.issue || v.skipped ? "warning" : undefined}>{v.issue ?? `${v.files.toLocaleString()} files · ${v.skipped.toLocaleString()} entries skipped`}</span>
        {v.recovery?.requested.deleted && <span className="recovery-line">{v.recovery.deleted_files.toLocaleString()} deleted files recovered · {v.recovery.metadata_only.toLocaleString()} records with metadata only</span>}
        {v.recovery?.requested.unallocated && <span className="recovery-line">{humanSize(v.recovery.free_bytes)} of free space saved for YARA · {v.recovery.carved.toLocaleString()} files found by signature</span>}
        {v.recovery?.warnings.map(w => <span className="recovery-line warning" key={w}>{w}</span>)}
      </div>)}
      <p>File hashes, original locations and skipped entries are recorded in AUDIT\\{image.directory}.files.jsonl.</p>
    </details>
  );
}

function PathField({
  value,
  onChange,
  placeholder,
  browseTitle,
  directory = true,
  extensions,
  allowImage = false,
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
  allowImage?: boolean;
  autoFocus?: boolean;
  disabled?: boolean;
  onError?: (message: string) => void;
}) {
  const browse = async (disk = false) => {
    try {
      const selected = await pickPath({
        title: disk ? "Choose a disk image" : browseTitle,
        initial: readablePath(value.trim()),
        extensions: disk ? imageExtensions : directory ? undefined : extensions,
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
        aria-label={placeholder}
        title={readablePath(value)}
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
        {allowImage ? "Folder" : "Browse"}
      </button>
      {allowImage && (
        <button className="path-browse" type="button" disabled={disabled} onClick={() => void browse(true)}
          title="VMware, Hyper-V, E01, Ex01 or raw disk image">
          <HardDrive size={14} /> Disk image
        </button>
      )}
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
                  <span title={value}>{label==="Any artifact" || label==="Any event" ? eventLabel(value) : value}</span>
                </label>
              ))
            )}
          </div>
        </div>
      )}
    </div>
  );
}

function EvidenceTable({ inventory, busy, ready, onParse }: {
  inventory: Inventory;
  busy: boolean;
  ready: boolean;
  onParse: (item: Artifact) => void;
}) {
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(0);
  const rows = useMemo(() => matchingArtifacts(inventory.artifacts, search), [inventory, search]);
  const system = detectedSystem(inventory);
  const manual = useMemo(() => new Set(inventory.artifacts.filter(item =>
    item.parser && !parserApplies(item.parser, item.path, system)
  )), [inventory, system]);
  const size = 100;
  const start = Math.min(page, Math.max(0, Math.ceil(rows.length / size) - 1)) * size;
  const end = Math.min(rows.length, start + size);
  const format = (value: number) => value.toLocaleString();
  const found = Object.values(inventory.detected).reduce((n, count) => n + count, 0);
  return <>
    {inventory.truncated && <Feedback tone="warning">
      Showing {format(inventory.artifacts.length)} of {format(found)} artifacts.
      Refresh inventory on older cases before parsing. Folder jobs scan the entire collection.
    </Feedback>}
    {!!manual.size && <Feedback tone="info">
      {manual.size.toLocaleString()} {manual.size === 1 ? "file is" : "files are"} outside the automatic parser selection
      {system && system !== "Unknown" ? " (" + system + ")" : ""}. Use Manual to parse a file separately.
    </Feedback>}
    <div className="artifact-tools">
      <label><Search size={15} /><input type="search" placeholder="Find a path or artifact type"
        aria-label="Find a path or artifact type" value={search}
        onChange={e => { setSearch(e.target.value); setPage(0); }} /></label>
      <span aria-live="polite">{rows.length ? format(start + 1) + "–" + format(end) + " of " + format(rows.length) : "No matching artifacts"}</span>
      <button aria-label="Previous artifacts" disabled={start === 0} onClick={() => setPage(start / size - 1)}><ChevronLeft size={16} /></button>
      <button aria-label="Next artifacts" disabled={end === rows.length} onClick={() => setPage(start / size + 1)}><ChevronRight size={16} /></button>
    </div>
    <div className="artifact-table" key={start + "|" + search}>
      <div className="artifact-row head">
        <span>ARTIFACT</span><span>TYPE</span><span>SIZE</span><span>ACTION</span>
      </div>
      {rows.slice(start, end).map(item => (
        <div className="artifact-row" key={item.parser + "|" + item.path}>
          <span title={readablePath(item.path)}>{readablePath(item.path)}</span>
          <span>{item.kind}</span><span>{humanSize(item.size)}</span>
          <button disabled={busy || !item.parser || !ready}
            title={!ready ? "Restore Vamparser in Updates" : manual.has(item)
              ? "Excluded from Parse discovered. Run this parser separately." : item.parser === "linux-audit"
              ? "Parse this audit log and its rotations in the same folder" : item.parser === "linux-processes"
                ? "Parse saved processes and match their socket descriptors and container groups" : "Parse this file"}
            onClick={() => onParse(item)}><Play size={13} />{manual.has(item) ? "Manual" : "Parse"}</button>
        </div>
      ))}
    </div>
  </>;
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
  const [recoverDeleted, setRecoverDeleted] = useState(true);
  const [recoverFree, setRecoverFree] = useState(false);
  const [compact, setCompact] = useState(false);
  const [includeDisk,setIncludeDisk]=useState(false);
  const [imageProgress, setImageProgress] = useState<ImageProgress | null>(null);
  const [stoppingImage, setStoppingImage] = useState(false);
  const [parserError, setParserError] = useState<string>();
  const [batchMeter,setBatchMeter]=useState<BatchMeter>();
  const [batchRunning, setBatchRunning] = useState(false);
  const [savedEvidence, setSavedEvidence] = useState<SavedEvidence | null>(null);
  // The text field in Evidence can contain an unfinished edit. Only a
  // successful discovery or a restored case record can supply a scan target.
  const evidence = savedEvidence?.path === evidencePath ? savedEvidence : null;
  const inventory = evidence?.inventory ?? null;
  const parserSystem = detectedSystem(inventory);
  const parserTasks = useMemo(() =>
    inventory ? parserInputs(inventory.artifacts, evidencePath, parserSystem) : [],
    [inventory, evidencePath, parserSystem],
  );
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
  const [notice, setNotice] = useState<(Notice & { scope: View | "parser" | "app" })>();
  const [working, setBusy] = useState(false);
  const [view, setCurrentView] = useState<View>("case");
  function notify(tone: Tone, text: string, scope: View | "parser" | "app" = view) {
    setNotice({ tone, text, scope });
  }
  const showError = (text: string) => notify("error", text);
  function dismissNotice() {
    setNotice(undefined);
  }
  const [labTarget,setLabTarget]=useState<import("./ImageExplorer").FolderTarget>();
  const [labLoaded, setLabLoaded] = useState(false);
  const [labBusy, setLabBusy] = useState(false);
  useEffect(() => { if (view === "scripts") setLabLoaded(true); }, [view]);
  const [browseSource, setBrowseSource] = useState("");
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
  const [scanSteps,setScanSteps]=useState<string[]>([]);
  const [scanStage, setScanStage] = useState("");
  const [previewing, setPreviewing] = useState(false);
  const [preview, setPreview] = useState<{ path: string; profile: EvidenceProfile } | null>(null);
  const [allYara, setAllYara] = useState(false);
  const [lastScan, setLastScan] = useState<{ path: string; result: DetectionRunSummary } | null>(null);
  const [scanRevision, setScanRevision] = useState(0);
  const busy = labBusy || working || validating || batchRunning || !!activeJobId || !!scanStage || previewing || restarting;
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
  const [visibleColumns, setVisibleColumns] = useState<string[]>(() => {
    try {
      const cols = JSON.parse(readExplorerSetting("columns") || "null");
      if (Array.isArray(cols) && cols.length && new Set(cols).size === cols.length &&
          cols.every(c => Object.prototype.hasOwnProperty.call(columnLabels,c))) return cols;
    } catch {}
    return Object.keys(columnLabels);
  });
  const tablePosition = useRef({row:0, left:0, atEnd:false});
  const [jumpOpen,setJumpOpen] = useState(false);
  const [collapsed,setCollapsed] = useState(() => readExplorerSetting("collapsed")==="true");
  useEffect(() => {
    try {
      localStorage.setItem("vamphunt:explorer-columns",JSON.stringify(visibleColumns));
      localStorage.setItem("vamphunt:explorer-collapsed",String(collapsed));
    } catch {}
  },[visibleColumns,collapsed]);
  function setView(next: View) {
    if (view==="connections" && next!==view) graphResume.current=graphState.current?.() ?? graphResume.current;
    setJumpOpen(false);
    setCurrentView(next);
  }
  function snapshot() {
    const scroll = [".workspace", ".event-table", ".lead-list-modern"].map(selector => {
      const el = document.querySelector(selector);
      return {selector, top: el?.scrollTop ?? 0, left: el?.scrollLeft ?? 0};
    });
    return { activeCase, view, eventFilter, appliedFilter:lastFilter.current, visibleColumns, showFilters,
      selectedEvents, eventId:sourceRecord?.event_id, leadFilter:lastLeadFilter.current, reportTab,
      findingTitle, findingSeverity, findingNotes, reportSeverities, includeReportFindings, includeReportLeads,
      evidencePath, allYara, casesRoot, backupDirectory, caseAction, openPath, caseName, examiner,
      importPath, scroll, graph:graphState.current?.()??graphResume.current, lastScan, preview, browseSource };
  }
  type Snapshot = ReturnType<typeof snapshot>;
  const restoring = useRef<Snapshot | null>(null);
  const graphState = useRef<(() => import("./GraphView").GraphState) | null>(null);
  const graphResume = useRef<import("./GraphView").GraphState | undefined>(undefined);
  const inspected = useRef<number | undefined>(undefined);
  const saveWork = useRef(()=>{});
  const storageWarning = useRef(false);
  saveWork.current = () => {
    if (!activeCase || currentCase.current!==activeCase || restoring.current) return;
    const key="vamphunt:work:"+activeCase.path;
    try {
      const work={
        id:activeCase.id, view, eventFilter, appliedFilter:lastFilter.current, position:tablePosition.current,
        eventId:sourceRecord?.event_id??inspected.current, showFilters, selectedEvents, leadFilter:lastLeadFilter.current, reportTab,
        findingTitle, findingNotes, findingSeverity, reportSeverities, includeReportFindings, includeReportLeads,
        graph:graphState.current?.()??graphResume.current, browseSource, evidencePath,
      };
      try {localStorage.setItem(key,JSON.stringify(work))}
      catch {
        // Preserve text drafts first if the WebView profile is almost full.
        localStorage.setItem(key,JSON.stringify({...work,graph:undefined}));
      }
    } catch {
      if (!storageWarning.current) {
        storageWarning.current=true;
        notify("warning","Could not save your place on this device. Save any unfinished findings before closing.","app");
      }
    }
  };
  useEffect(()=>{
    const save=()=>saveWork.current();
    let timer=0;
    const schedule=()=>{window.clearTimeout(timer);timer=window.setTimeout(save,350)};
    const events=["input","change","click","scroll","pointerup","wheel"];
    events.forEach(name=>window.addEventListener(name,schedule,true));
    window.addEventListener("vamphunt:save",save);
    window.addEventListener("pagehide",save);
    return ()=>{
      window.clearTimeout(timer);
      events.forEach(name=>window.removeEventListener(name,schedule,true));
      window.removeEventListener("vamphunt:save",save);
      window.removeEventListener("pagehide",save);
    };
  },[]);
  useEffect(()=>{
    const timer=window.setTimeout(()=>saveWork.current(),400);
    return ()=>window.clearTimeout(timer);
  },[view,activeCase,selectedEvents,eventPage,sourceRecord,findingTitle,findingNotes]);

  async function restartUpdate() {
    if (busy || running || updates.task || !updates.staged) return;
    const token = crypto.randomUUID().replaceAll("-", "");
    setRestarting(true);
    try {
      window.dispatchEvent(new Event("vamphunt:save"));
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
      let restored = false;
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
          setBrowseSource(saved.browseSource ?? "");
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
        restored = true;
        notify(result === "restored" ? "warning" : "success",
          result === "restored" ? "Update failed. Previous version restored." : "Update complete. Workspace restored.", "app");
      } catch (e) {
        notify("error", "Could not resume after updating. " + String(e), "app");
      } finally {
        if (!stopped) {
          // An offline case can prevent restoration even when the app started successfully.
          try {
            await invoke("update_ready", {token});
            if (restored) localStorage.removeItem(key);
            await updates.refreshParser();
          } catch (error) {
            notify("error", "Could not confirm the update. " + String(error), "app");
          }
          setRestarting(false);
        }
      }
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
        if (!stopped) notify("error", String(error), "parser");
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
    if (!saved) { setFindingTitle(""); setFindingNotes(""); setFindingSeverity("Medium"); }
    setSourceRecord(null);
    setFindings([]);
    setLeadCounts(null);
    lastLeadFilter.current = saved?.leadFilter??null;
    if(!saved){
      setReportSeverities([...reportSeverityOptions]);
      setIncludeReportFindings(true);
      setIncludeReportLeads(true);
    }
    setReportTab(saved?.reportTab??"findings");
    graphResume.current=saved?.graph;
    inspected.current=saved?.eventId;
    if(saved) {
      setFindingTitle(saved.findingTitle); setFindingNotes(saved.findingNotes); setFindingSeverity(saved.findingSeverity);
      setIncludeReportFindings(saved.includeReportFindings);setIncludeReportLeads(saved.includeReportLeads);
      setReportSeverities(saved.reportSeverities);
      setCurrentView(saved.view);
    } else tablePosition.current={row:0,left:0,atEnd:false};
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
      const items = await invoke<Finding[]>("list_findings", { casePath: activeCase.path });
      if (currentCase.current !== activeCase) return false;
      setFindings(items);
      return true;
    } catch (error) {
      if (currentCase.current !== activeCase) return false;
      setFindings([]);
      showError(String(error));
      return false;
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
      notify(profile.system === "Unknown" ? "warning" : "success",
        `Evidence OS · ${profile.system}. ${profile.evtx.toLocaleString()} EVTX files and ${profile.mft.toLocaleString()} MFT files. No rules were run.`,
      );
    } catch (error) {
      if (currentCase.current === activeCase) {
        setScanError(String(error));
        dismissNotice();
      }
    } finally {
      setPreviewing(false);
    }
  }

  async function runDetections() {
    if (busy || running || !activeCase || !scanPath) return;
    setScanError("");
    setScanSteps([]);
    setScanStage("Starting scan");
    let finished = false;
    notify("progress", "Checking the selected evidence and choosing compatible rules…");
    try {
      const onProgress = new Channel<string>((stage) => {
        if (!finished && currentCase.current === activeCase) {
          setScanStage(stage);
          setScanSteps(steps=>[...steps,stage]);
        }
      });
      const result = await invoke<DetectionRunSummary>("run_detection_scan", {
        casePath: activeCase.path,
        evidencePath: scanPath,
        allYara,
        includeDisk:includeDisk && !!inventory?.disk_image?.deferred_files,
        onProgress,
      });
      if (currentCase.current !== activeCase) return;
      setLastScan({ path: scanPath, result });
      setPreview(null);
      const issues = result.folders?.reduce((n, f) => n + f.issue_count, 0) ?? 0;
      notify(issues ? "warning" : "success",
        `Analysis completed. ${result.total_new_leads.toLocaleString()} new leads from ${result.files_considered.toLocaleString()} files. ` +
        (result.yara.excluded
          ? `${result.yara.excluded.toLocaleString()} YARA rules excluded by OS.`
          : `Full YARA pack. ${result.yara.reason}.`) +
        (issues ? ` Check Last scan for ${issues} rule folder ${issues === 1 ? "issue" : "issues"}.` : ""),
      );
    } catch (error) {
      if (currentCase.current === activeCase) {
        setScanError(String(error));
        dismissNotice();
      }
    } finally {
      finished = true;
      setScanStage("");
      // A later engine may fail after an earlier layer saved valid leads.
      setLeadCounts(null);
      setScanRevision((value) => value + 1);
    }
  }
  async function draftLead(lead: import("./RuleMatches").DetectionLead) {
    if (!activeCase || busy) return;
    setBusy(true);
    try {
      const ids=await invoke<number[]>("linked_events",{casePath:activeCase.path,leadId:lead.id});
      if(currentCase.current!==activeCase)return;
      const merged=Array.from(new Set([...selectedEvents,...ids]));
      if (merged.length>2000) throw Error("Select fewer events before adding this match.");
      setSelectedEvents(merged);
      if(!findingTitle.trim()) {
        setFindingTitle(lead.title);
        if(["Critical","High","Medium","Low"].includes(lead.severity)) setFindingSeverity(lead.severity);
      }
      const note=[lead.title,lead.source+" · "+lead.rule_id,lead.target].join("\n");
      setFindingNotes(current=>current.includes(note)?current:[current,note].filter(Boolean).join("\n\n"));
      if (completed.connections) { setReportTab("findings"); setView("report"); }
      notify("success","Added to the finding draft."+(merged.length?"":" Select supporting events in Event explorer.")+
        (completed.connections?"":" Finish Connections to open Report."),"app");
    } catch (e) { showError(String(e)); }
    finally { setBusy(false); }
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
      if (await refreshFindings()) notify("success", "Finding created with supporting events.");
    } catch (error) {
      showError(String(error));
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
      if (await refreshGeneratedReports()) notify("success", `Report saved: ${path}`);
    } catch (error) {
      showError(String(error));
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
      if (currentCase.current !== activeCase) return false;
      setGeneratedReports(reports);
      return true;
    } catch (error) {
      if (currentCase.current === activeCase) notify("error", String(error), "report");
      return false;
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
      if (currentCase.current === activeCase) notify("error", String(error), "report");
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
      notify("progress", "Loading saved investigation…");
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
    if (restore && !restoring.current) {
      try {
        const saved=JSON.parse(localStorage.getItem("vamphunt:work:"+value.path)||"null");
        if (saved?.id===value.id && Array.isArray(saved.selectedEvents) && Array.isArray(saved.reportSeverities)) {
          const state=restoredProgress(history,summary?.events??0,!!discovery,discovery?.path,detectedSystem(discovery?.inventory));
          const allowed:Record<View,boolean>={case:true,evidence:true,image:true,detections:true,scripts:true,
            jobs:state.validated,connections:state.parsed,report:state.parsed&&!!summary?.relationships,explorer:!!summary?.events};
          const resume:View=Object.prototype.hasOwnProperty.call(allowed,saved.view) && allowed[saved.view as View]?saved.view:"case";
          restoring.current={...snapshot(),...saved,activeCase:value,view:resume,
            browseSource:typeof saved.browseSource==="string" && !/^[\\/]{2}/.test(saved.browseSource) &&
              saved.browseSource===discovery?.inventory?.disk_image?.source?saved.browseSource:""};
          tablePosition.current=saved.position??{row:0,left:0,atEnd:false};
        }
      } catch { restoring.current=null; }
    }
    currentCase.current = value;
    setActiveCase(value);
    setLabLoaded(false);
    setLabTarget(undefined);
    storageWarning.current=false;
    setBrowseSource(restoring.current?.browseSource??"");
    setRecoverDeleted(true);
    setCompact(false);setIncludeDisk(false);
    setRecoverFree(false);
    setJobs(history ?? []);
    setParserError(undefined);
    setSavedEvidence(discovery);
    setScanError("");
    setLastScan(null);
    setScanSteps([]);
    setPreview(null);
    setAllYara(false);
    setOverview(summary);
    setGeneratedReports(reports);
    setRestored(
      restore
        ? { path, ...restoredProgress(history, summary?.events ?? 0, !!discovery, discovery?.path, detectedSystem(discovery?.inventory)) }
        : null,
    );
    setEvidencePath(path);
    notify(unavailable.length ? "warning" : "success",
      `${restore ? "Opened" : "Created"} ${value.id}` +
      (unavailable.length ? `. Could not load ${unavailable.join(", ")}.` : ""),
    );
  }

  function changeEvidencePath(path: string) {
    if (path !== evidencePath) {
      setRecoverFree(false);
      setBrowseSource("");
      setCompact(false);
      setIncludeDisk(false);
      if (notice?.scope === "evidence" || notice?.scope === "parser") dismissNotice();
    }
    setEvidencePath(path);
    setScanError("");
    setParserError(undefined);
  }

  async function exportTimeline(filtered = false) {
    if (!activeCase) return;
    setBusy(true);
    try {
      const path = await invoke<string>(filtered?"export_filtered_csv":"export_timeline_csv", {
        ...(filtered ? {filter:lastFilter.current} : {}),
        casePath: activeCase.path,
      });
      if (await refreshGeneratedReports()) notify("success", `Timeline CSV saved: ${path}`);
    } catch (error) {
      showError(String(error));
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
      notify("success", `Opened ${item.name}.`);
    } catch (error) {
      showError(String(error));
    }
  }
  async function revealGeneratedReport(item: GeneratedReport) {
    if (!activeCase) return;
    try {
      await invoke("reveal_generated_report", {
        casePath: activeCase.path,
        reportPath: item.path,
      });
      notify("success", `Showing ${item.name} in Explorer.`);
    } catch (error) {
      showError(String(error));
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
      notify("success", `Deleted ${target.name}.`);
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
      if (await refreshFindings()) notify("success", `Finding marked ${status}.`);
    } catch (error) {
      showError(String(error));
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
      if (request === sourceRequest.current) setNotice({ tone: "error", text: String(error), scope: "explorer" });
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
      showError(String(error));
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
      showError(String(error));
    } finally {
      setBusy(false);
    }
  }

  async function discover() {
    if (!activeCase) return;
    setValidating(true);
    setScanError("");
    setParserError(undefined);
    let reading = true;
    try {
      const onProgress = new Channel<ImageProgress>((p) => {
        if (reading) setImageProgress(p);
      });
      notify("progress",
        reviewingSavedEvidence
          ? "Refreshing the artifact list from case evidence…"
          : selectingImage ? "Checking the disk layout…" : "Copying evidence into the active case and recording SHA-256 values...",
      );
      const imported = reviewingSavedEvidence
        ? null
        : await invoke<EvidenceImport>("import_evidence", {
            casePath: activeCase.path,
            sourcePath: evidencePath,
            recovery: selectingImage ? { deleted: recoverDeleted, unallocated: recoverFree,artifacts_only:compact } : undefined,
            onProgress,
          });
      reading = false;
      setImageProgress(null);
      const directory = imported?.path ?? evidencePath;
      if (imported && selectingImage) {
        setEvidencePath(directory);
        notify("progress", "Looking for artifacts in the extracted files…");
      }
      const result = await invoke<Inventory>("inventory_evidence", {
        casePath: directory,
        investigationPath: activeCase.path,
      });
      if (!result.has_readable_evidence) {
        if (evidence) setSavedEvidence({ ...evidence, available: false });
        showError("No readable evidence files found. Choose a folder containing collected files.");
        return;
      }
      setEvidencePath(directory);
      setLastScan(null);
      setPreview(null);
      setSavedEvidence({ path: directory, inventory: result, available: true });
      localStorage.setItem(`vamphunt:evidence:${activeCase.path}`, directory);
      const source = imported && !imported.reused
        ? `Imported and hashed ${imported.files.toLocaleString()} ${imported.files === 1 ? "file" : "files"} (${humanSize(imported.bytes)}).`
        : reviewingSavedEvidence ? "Inventory refreshed." : "Case evidence scanned.";
      const resultNotice = discoveryNotice(result, source);
      notify(resultNotice.tone, resultNotice.text);
    } catch (error) {
      if (evidence) setSavedEvidence({ ...evidence, available: false });
      const failure = importFailure(error);
      notify(failure.tone, failure.text);
    } finally {
      reading = false;
      setImageProgress(null);
      setStoppingImage(false);
      setValidating(false);
    }
  }

  async function runParser(item: Artifact) {
    if (!activeCase) {
      notify("warning", "Create or open a case first.");
      return;
    }
    setBusy(true);
    setParserError(undefined);
    notify("progress", `Running ${item.parser}…`, "parser");
    try {
      const result = await executeParser(item);
      if (result.status === "completed") await refreshOverview(activeCase);
      notify(result.status === "completed" ? "success" : result.status === "cancelled" ? "warning" : "error",
        result.status === "completed"
          ? `Completed and normalized: ${result.output}`
          : result.status === "cancelled"
            ? "Parser cancelled."
            : "Parser failed. Review the case audit record.",
        "parser",
      );
    } catch (error) {
      notify("error", String(error), "parser");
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
        notify("warning", `Removed unavailable ${item.name} from Recent cases.`);
      } else {
        showError(reason);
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
      for(const key of ["work","lab-draft","image-location"]) localStorage.removeItem("vamphunt:"+key+":"+target.path);
      forgetRecentCase(target);
      if (activeCase?.path === target.path) {
        setActiveCase(null);
        setSavedEvidence(null);
        setView("case");
      }
      setCaseToDelete(null);
      notify("success", `Deleted ${target.name}.`);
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
        notify("warning", `Removed missing ${target.name} from Recent cases.`);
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
      lastFilter.current = {...next,page:page.page};
      setEventPage(page);
      setEventFilter(draft=>draft.page===next.page && draft.page!==page.page ? {...draft,page:page.page}:draft);
    } catch (error) {
      if (eventRequest.current === requestId) setEventError(String(error));
    } finally {
      if (eventRequest.current === requestId) {
        eventRequest.current = null;
        setLoadingEvents(false);
      }
    }
  }, [activeCase]);

  function related(scope: Partial<EventFilter>) {
    const next = {...emptyFilter,...scope};
    lastFilter.current = next;
    setEventFilter(next);
    setShowFilters(false);
    setSourceRecord(null);
    inspected.current = undefined;
    tablePosition.current = {row:0,left:0,atEnd:false};
    setView("explorer");
  }
  function applyEventFilter(next: EventFilter) {
    stopSearch();
    tablePosition.current = {row:0,left:tablePosition.current.left,atEnd:false};
    sourceRequest.current++;
    setSourceRecord(null);
    setJumpOpen(false);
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
        ? current.length===1 ? current : current.filter((value) => value !== column)
        : [...current, column],
    );
  }

  async function backupCase() {
    if (!activeCase) return;
    setBusy(true);
    notify("progress", "Creating and verifying the case backup...");
    try {
      const result = await invoke<ArchiveResult>("export_case", {
        casePath: activeCase.path,
        destination: backupDirectory,
      });
      notify("success",
        `Backup saved: ${result.path} · ${result.files.toLocaleString()} files · ${humanSize(result.bytes)} · SHA-256 ${result.sha256}`,
      );
    } catch (error) {
      showError(String(error));
    } finally {
      setBusy(false);
    }
  }

  async function importCase() {
    setBusy(true);
    notify("progress", "Verifying and importing the case backup...");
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
      showError(String(error));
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
      notify("progress", "Stopping the current parser job...", "parser");
    } catch (error) {
      showError(String(error));
    }
  }

  async function parseDiscovered(retry?: ParserJob | "all") {
    if (!activeCase || !inventory || !parserReady) return;
    const tasks: {task:Artifact;previous?:ParserJob}[] = retry
      ? Array.from(retryable, ([previous,task])=>({previous,task})).filter(pair=>retry==="all"||pair.previous===retry)
      : parserTasks.map(task=>({task}));
    const start=performance.now();
    if (!tasks.length) {
      notify("warning", "No supported artifacts are ready to parse.", "parser");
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
        const {task,previous} = tasks[index];
        setBatchMeter({start,index,total:tasks.length,name:task.kind,errors:failed.length});
        notify("progress", `Parsing ${index + 1} of ${tasks.length}: ${task.kind}`, "parser");
        try {
          const result = await executeParser(
            task,
            previous ? retryJobId(previous.job_id) : batchJobId(batch, tasks.length, index),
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
        ? ` ${failed.length} failed. Open Parser jobs to review the errors.`
        : "";
      notify(failed.length ? "error" : cancelled ? "warning" : "success",
        `${completed} parser ${completed === 1 ? "job" : "jobs"} completed.${suffix}${cancelled ? " Batch cancelled." : ""}`,
        "parser",
      );
    } catch (error) {
      notify("error", String(error), "parser");
    } finally {
      setBatchMeter(undefined);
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
    () => parserProgress(jobs, evidencePath, parserSystem),
    [jobs, evidencePath, parserSystem],
  );
  const jobGroups=useMemo(()=>{
    const groups=new Map<string,ParserJob[]>();
    for (const job of jobs) {
      if (!groups.has(job.parser)) groups.set(job.parser,[]);
      groups.get(job.parser)!.push(job);
    }
    return Array.from(groups);
  },[jobs]);
  const retryable = useMemo(() => {
    const matches = new Map<ParserJob, Artifact>();
    if (progress.failed.length === 0) return matches;
    const paths = new Map(parserTasks.map(t => [t.parser + "|" + evidenceKey(t.path), t]));
    for (const job of progress.failed) {
      const task = paths.get(job.parser + "|" + evidenceKey(job.input));
      if (task) matches.set(job, task);
    }
    return matches;
  }, [parserTasks, progress.failed]);
  const running = batchRunning || !!activeJobId || progress.running;
  const activeJob = activeJobId ? jobs.find((job) => job.job_id === activeJobId) : undefined;
  const reviewingSavedEvidence = !!evidence || (!!restored?.validated && restored.path === evidencePath);
  const selectingImage = !reviewingSavedEvidence && /\.(vmdk|a?vhdx?|ex?01|img|raw|dd)$/i.test(evidencePath.trim());
  const imageSource = selectingImage ? evidencePath.trim() : inventory?.disk_image?.source;
  const hint = selectingImage ? imageHint(evidencePath, true) : "";
  const inventoryNotice = reviewingSavedEvidence && !validating
    ? savedInventoryNotice(evidence?.available !== false && (!inventory || inventory.has_readable_evidence), inventory)
    : undefined;
  function exploreImage() {
    setBrowseSource(view==="evidence" ? imageSource||browseSource : browseSource||imageSource||"");
    setView("image");
  }
  const completed = workflowProgress({
    caseOpen: !!activeCase,
    validated: inventory?.has_readable_evidence === true || reviewingSavedEvidence,
    parsed: progress.complete || (restored?.path === evidencePath && restored.parsed),
    relationships: overview?.relationships ?? 0,
    reports: generatedReports,
  });
  const hasParsedRecords = Boolean(
    activeCase &&
      ((overview?.events ?? 0) > 0 ||
        jobs.some((job) => job.status === "completed" && job.normalized_events > 0)),
  );

  const activeNotice = notice && (
    notice.scope === view || notice.scope === "app" ||
    (notice.scope === "parser" && (view === "evidence" || view === "jobs"))
  ) ? notice : undefined;
  const runningElsewhere = activeJob?.status === "running" && view !== "jobs" && view !== "image";
  const feedback = runningElsewhere ? (
    <Feedback tone="progress">{activeJob.parser} · {activeJob.message}</Feedback>
  ) : activeNotice && !(activeNotice.tone === "progress" &&
      ((view === "jobs" && running) || (view === "detections" && scanStage))) && (
    <Feedback tone={activeNotice.tone} onDismiss={activeNotice.tone === "progress" ? undefined : dismissNotice}>
      {readablePath(activeNotice.text)}
    </Feedback>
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
          labBusy ? "A script is running."
          : running ? "Parser jobs are running."
          : scanStage ? "A rule scan is running."
          : updates.task && updates.task !== "check" ? "An update is in progress."
          : busy ? "Work is still in progress."
          : undefined
        }
      />
      <main className={"shell"+(collapsed?" compact-nav":"")+(showUpdates?" showing-updates":"")} {...(restarting?{inert:""}:{})}>
      <aside>
        <div className="brand">
          <div className="mark">
            <VampHuntLogo size={24} />
          </div>
          <div>
            <strong>VampHunt</strong>
            <span>Evidence into answers</span>
          </div>
          <button className="sidebar-toggle" aria-label={collapsed?"Expand sidebar":"Collapse sidebar"}
            title={collapsed?"Expand sidebar":"Collapse sidebar"} aria-expanded={!collapsed} aria-controls="case-navigation"
            onClick={()=>setCollapsed(c=>!c)}>
            {collapsed
              ? <ArrowRightFromLine size={20} strokeWidth={1.7} aria-hidden="true" />
              : <ArrowLeftToLine size={20} strokeWidth={1.7} aria-hidden="true" />}
          </button>
        </div>
        <nav id="case-navigation" className="sidebar-nav" aria-label="Case navigation" onClickCapture={e=>{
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
              disabled={!activeCase}
              title={activeCase ? "Image explorer · Read-only" : "Open a case first"}
              className={view === "image" ? "active" : ""}
              aria-current={view === "image" ? "page" : undefined}
              onClick={exploreImage}
            >
              <HardDrive size={16} aria-hidden="true" />
              Image explorer
              {!activeCase && <LockKeyhole size={13} aria-hidden="true" />}
            </button>
            <button
              disabled={!hasParsedRecords}
              title={!hasParsedRecords ? "Parse evidence before opening Event explorer" : "Event explorer"}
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
              title={activeCase ? "Rule matches" : "Open a case first"}
              className={view === "detections" ? "active" : ""}
              aria-current={view === "detections" ? "page" : undefined}
              onClick={() => setView("detections")}
            >
              {scanStage ? <LoaderCircle className="scan-spinner" size={16} aria-hidden="true" /> : <Radar size={16} aria-hidden="true" />}
              Rule matches
              {!activeCase && <LockKeyhole size={13} aria-hidden="true" />}
            </button>
            <button
              disabled={!activeCase}
              className={view === "scripts" ? "active" : ""}
              aria-current={view === "scripts" ? "page" : undefined}
              title={activeCase ? "Script Lab" : "Open a case first"}
              onClick={() => setView("scripts")}
            >
              {labBusy ? <LoaderCircle className="scan-spinner" size={16} /> : <SquareTerminal size={16} aria-hidden="true" />}
              Script Lab
              {!activeCase && <LockKeyhole size={13} aria-hidden="true" />}
            </button>
          </div>
        </nav>
        <button className="updates-nav" title="Updates" aria-current={showUpdates?"page":undefined} onClick={()=>setShowUpdates(!showUpdates)}>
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
                window.dispatchEvent(new Event("vamphunt:save"));
                currentCase.current = null;
                setActiveCase(null);
                dismissNotice();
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
              <button onClick={() => { dismissNotice(); setCaseAction("create"); }}>
                Create case
              </button>
              <button onClick={() => { dismissNotice(); setCaseAction("open"); }}>
                Open case folder
              </button>
              <button onClick={() => { dismissNotice(); setCaseAction("import"); }}>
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
                    onClick={() => { dismissNotice(); setCaseAction("none"); }}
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
                        onError={showError}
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
                        onError={showError}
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
                        onError={showError}
                      />
                      <PathField
                        value={casesRoot}
                        onChange={setCasesRoot}
                        placeholder="Cases folder"
                        browseTitle="Choose cases folder"
                        disabled={busy}
                        onError={showError}
                      />
                      <button
                        disabled={busy || !importPath.trim()}
                        onClick={importCase}
                      >
                        Verify and import
                      </button>
                    </>
                  )}
                  {feedback}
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
                  onError={showError}
                />
                <button disabled={busy} onClick={backupCase}>
                  Create backup
                </button>
              </div>
            </section>
          </>
        )}
        {activeCase && (view === "scripts" || labLoaded) && (
          <Suspense fallback={view === "scripts" ? <Feedback tone="progress">Opening Script Lab…</Feedback> : null}>
            <ScriptLab target={labTarget} key={activeCase.path} casePath={activeCase.path} active={view === "scripts"}
              evidence={evidencePath.trim()} image={imageSource || (!evidencePath.trim() && browseSource) || undefined}
              os={evidence ? parserSystem : undefined} ready={hasParsedRecords}
              busy={busy} working={setLabBusy} openUpdates={()=>setShowUpdates(true)}
              onNote={text=>setFindingNotes(current => current ? current+"\n\n"+text : text)} />
          </Suspense>
        )}
        {activeCase && view === "image" && (
          <ImageExplorer labBusy={labBusy} openLab={target=>{setLabTarget(target);setView("scripts")}} key={activeCase.path} caseKey={activeCase.path} initialSource={browseSource} onSource={setBrowseSource} formatSize={humanSize} />
        )}
        {activeCase && view === "evidence" && (
          <>
            <section className="evidence-panel" aria-labelledby="evidence-heading">
              <h2 id="evidence-heading">Evidence source</h2>
              <PathField
                value={evidencePath}
                placeholder="Evidence folder or disk image"
                allowImage
                onChange={changeEvidencePath}
                browseTitle="Choose collected evidence folder"
                disabled={busy}
                onError={showError}
              />
              {selectingImage && !validating && <>
                {hint && <Feedback compact tone="info">{hint}</Feedback>}
                <fieldset className="image-options" disabled={busy}>
                  <legend>Disk import options</legend>
                  <div>
                    <OptionSwitch icon={FileStack} label="Compact import" checked={compact} onChange={setCompact}>
                      Copy only the files needed for parsing and their related data.
                    </OptionSwitch>
                    <OptionSwitch icon={FileClock} label="Recover deleted files" checked={recoverDeleted} onChange={setRecoverDeleted}>
                      Look for deleted entries and recover any file data still available.
                    </OptionSwitch>
                    <OptionSwitch icon={ScanLine} label="Include unallocated space" checked={recoverFree} onChange={setRecoverFree}>
                      Save free space for YARA scans and look for files by signature.
                    </OptionSwitch>
                  </div>
                </fieldset>
                {compact && <Feedback compact tone="info">Keep the original image available to scan the remaining files in Rule matches.</Feedback>}
                {recoverFree && <Feedback tone="warning">
                  <strong>Extra storage required.</strong> Allow space for the full virtual disk and recovered files.
                </Feedback>}
              </>}
              {inventory?.disk_image && <ImageDetails image={inventory.disk_image} />}
              {inventoryNotice && !feedback && (
                <Feedback compact={inventoryNotice.tone === "info"} tone={inventoryNotice.tone}>{inventoryNotice.text}</Feedback>
              )}
              {!parserReady && (updates.parser || updates.parserError) && <Feedback tone="warning">
                Parsing requires Vamparser. <button className="parser-hint" onClick={() => setShowUpdates(true)}>Open Updates</button>
              </Feedback>}
              {imageProgress && (
                <div className="image-progress">
                  <Feedback compact tone="progress">{stoppingImage ? "Stopping import…" : imageProgressText(imageProgress)}</Feedback>
                  <progress aria-label="Disk image import" value={imageProgress.total ? imageProgress.bytes : undefined} max={imageProgress.total || 1} />
                </div>
              )}
              {batchMeter && <BatchProgress meter={batchMeter}/>}
              {(!imageProgress || activeNotice?.tone === "error") && feedback}
              <div className="evidence-actions">
                {imageSource && !validating && (
                  <button type="button" onClick={exploreImage} title="Inspect the original image in read-only mode">
                    <Eye size={15} />Browse image
                  </button>
                )}
                {selectingImage && !validating && (
                  <span><LockKeyhole size={13} />The original image stays unchanged.</span>
                )}
                <div>
                  {imageProgress ? <button disabled={stoppingImage} onClick={() => {
                    setStoppingImage(true);
                    void invoke("cancel_image_import").catch((error) => { setStoppingImage(false); showError(String(error)); });
                  }}><Square size={12} />{stoppingImage ? "Stopping…" : "Stop import"}</button> :
                  <button disabled={busy || !evidencePath.trim()} onClick={discover}
                    className={inventory?.artifacts.length && parserTasks.length && scanPath ? undefined : "primary"}>
                    {reviewingSavedEvidence ? <RefreshCw size={15} /> : <FolderSearch size={15} />}
                    {reviewingSavedEvidence ? "Refresh inventory" : "Import and discover"}
                  </button>}
                  {inventory && inventory.artifacts.length > 0 && (
                    <button className="primary" disabled={busy || !parserReady || !parserTasks.length || !scanPath}
                      title={!parserReady ? "Restore Vamparser in Updates" : !parserTasks.length ? "No matching parsers" : undefined}
                      onClick={() => void parseDiscovered()}>
                      <Play size={14} />Parse discovered
                    </button>
                  )}
                </div>
              </div>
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
                    <small>{inventory.disk_image ? "EXTRACTED SIZE" : "SOURCE SIZE"}</small>
                    <strong>{humanSize(inventory.bytes)}</strong>
                  </div>
                  <div>
                    <small>SUPPORTED</small>
                    <strong>
                      {Object.values(inventory.detected).reduce((n, count) => n + count, 0).toLocaleString()}
                    </strong>
                  </div>
                  <div>
                    <small>ARTIFACT TYPES</small>
                    <strong>{Object.keys(inventory.detected).length}</strong>
                  </div>
                </div>
                {parserSystem !== "Windows" && parserSystem !== "macOS" && <LinuxContext hosts={inventory.linux_context} />}
                <EvidenceTable key={evidencePath} inventory={inventory} ready={!!parserReady} busy={busy} onParse={runParser} />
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
            {feedback}
            {batchMeter && <BatchProgress meter={batchMeter}/>}
            {!running && (progress.failed.length > 0 || progress.excluded.length > 0) && (
              <div className="job-review">
                <strong>
                  {progress.completed.toLocaleString()} completed
                  {progress.failed.length > 0 && ` · ${progress.failed.length} failed`}
                  {progress.excluded.length > 0 && ` · ${progress.excluded.length} not required`}
                </strong>
                {retryable.size>1 && <button className="retry-group" disabled={busy||!parserReady||!scanPath}
                  onClick={()=>void parseDiscovered("all")}><RefreshCw size={13}/>Retry {retryable.size} failed jobs</button>}
                {progress.failed.map(job => (
                  <div key={job.job_id}>
                    <Feedback compact tone="error"><strong>{job.parser}</strong> · {job.message} {parserAdvice(job.message)}<code>{readablePath(job.input)}</code></Feedback>
                    {retryable.has(job) && <button disabled={busy || !parserReady || !scanPath}
                      title={!scanPath ? "Evidence unavailable" : !parserReady ? "Restore Vamparser in Updates" : "Run only this job"}
                      onClick={() => void parseDiscovered(job)}><RefreshCw size={13} />Retry</button>}
                  </div>
                ))}
                {progress.excluded.map(job => (
                  <div key={job.job_id}>
                    <Feedback compact tone="info">{job.parser} does not apply to this {parserSystem === "Windows" ? "Windows " : ""}evidence.
                      The original failure is in the history below.<code>{readablePath(job.input)}</code>
                    </Feedback>
                  </div>
                ))}
                {progress.completed > 0 && progress.completed + progress.excluded.length === progress.expected &&
                  <Feedback compact tone="success">You can open Connections without repeating the completed jobs.</Feedback>}
              </div>
            )}
            {jobs.length === 0 ? (
              <p className="empty-state">
                No parser jobs have been run for this case.
              </p>
            ) : (
              <div className="job-list" aria-label="Job history by parser">
                {jobGroups.map(([name,group])=><details className="job-group" key={name}>
                  <summary>{name} {group.some(j=>j.status==="failed"||j.status==="normalization_failed") && <small className="has-errors">Includes failed attempts</small>} <span>{group.length} {group.length===1?"job":"jobs"} · {group.reduce((total,job)=>total+(job.normalized_events||0),0).toLocaleString()} events</span></summary>
                  {group.map((job) => (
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
                        {job.status==="completed"
                          ? ` · ${job.normalized_events.toLocaleString()} events`
                          : ""}
                      </small>
                    </div>
                    <code title={readablePath(job.status === "completed" ? job.output ?? job.input : job.input)}>
                      {readablePath(job.status === "completed" ? job.output ?? job.input : job.input)}
                    </code>
                  </article>
                ))}
                </details>)}
              </div>
            )}
          </section>
        )}
        {activeCase && view === "detections" && (
          <RuleMatches
            key={activeCase.path}
            casePath={activeCase.path}
            lastFilter={lastLeadFilter}
            scanStage={scanStage} scanSteps={scanSteps}
            onEvents={lead=>related({lead:lead.id,context:"Rule · "+lead.title})}
            onFinding={draftLead}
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
            deferred={inventory?.disk_image?.deferred_files??0} includeDisk={includeDisk} setIncludeDisk={setIncludeDisk}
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
                    placeholder="Search events, artifacts, hosts, users, paths and processes"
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
                      <span title="Includes the full selected minute">To UTC</span>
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
                              checked={visibleColumns.includes(column)} disabled={visibleColumns.length===1 && visibleColumns[0]===column}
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

              {(lastFilter.current.context || lastFilter.current.cells?.length || lastFilter.current.from_utc) ? (
                <div className="scope-chips">
                  {lastFilter.current.context && <button title="Remove link filter" onClick={()=>applyEventFilter({...lastFilter.current,context:undefined,lead:undefined,edge:undefined,page:0})}>
                    <span>{lastFilter.current.context}</span><X size={13}/></button>}
                  {lastFilter.current.from_utc && <button onClick={()=>applyEventFilter({...lastFilter.current,from_utc:"",page:0})}>
                    From {lastFilter.current.from_utc.replace("T"," ")} UTC<X size={13}/></button>}
                  {lastFilter.current.cells?.map((c,i)=><button key={i} title={"Remove filter · "+c.value} onClick={()=>applyEventFilter({...lastFilter.current,page:0,cells:lastFilter.current.cells?.filter((_,j)=>j!==i)})}>
                    <span>{columnLabels[c.column]} {c.exclude?"≠":"="} {c.value || "(empty)"}</span><X size={13}/></button>)}
                </div>
              ) : null}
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

              {!loadingEvents && !eventError && !events.length && <div className="empty-events">
                No events match these filters. <button onClick={()=>applyEventFilter({...emptyFilter,page_size:eventFilter.page_size})}>Clear filters</button>
              </div>}
              <EventTable
                sort={lastFilter.current.sort||"time"} ascending={lastFilter.current.ascending??false}
                search={lastFilter.current.search} position={tablePosition} reorder={setVisibleColumns}
                onError={setEventError}
                onSort={column=>applyEventFilter({...lastFilter.current, page:0, sort:column,
                  ascending:column!==(lastFilter.current.sort||"time") || !(lastFilter.current.ascending??false)})}
                filter={item=>applyEventFilter({...lastFilter.current,page:0,cells:[
                  ...(lastFilter.current.cells??[]).filter(c=>c.column!==item.column || c.value!==item.value),item]})}
                events={events}
                selectedEvents={selectedEvents}
                visibleColumns={visibleColumns}
                eventDensity={eventDensity}
                textSize={eventTextSize}
                toggleEvent={toggleEvent}
                inspectEvent={inspectEvent}
              />

              <div className="pager">
                <button title="Export all matching events as CSV" disabled={!eventPage.total||busy||loadingEvents} onClick={()=>void exportTimeline(true)}><Download size={14}/>CSV</button>
                <button title="Start here in UTC" aria-expanded={jumpOpen} onClick={()=>setJumpOpen(!jumpOpen)}><Clock3 size={14}/>UTC</button>
                {jumpOpen && <form className="jump-utc" onKeyDown={e=>{if(e.key==="Escape")setJumpOpen(false)}} onSubmit={e=>{
                  e.preventDefault();
                  const from_utc=String(new FormData(e.currentTarget).get("from"));
                  applyEventFilter({...lastFilter.current,from_utc,to_utc:lastFilter.current.to_utc<from_utc?"":lastFilter.current.to_utc,page:0,sort:"time",ascending:true});
                }}>
                  <label>From UTC<input type="datetime-local" name="from" autoFocus required step="1" defaultValue={lastFilter.current.from_utc}/></label>
                  <button type="submit">Go</button><button type="button" aria-label="Cancel" onClick={()=>setJumpOpen(false)}><X size={14}/></button>
                </form>}
                <form className="page-input" key={eventPage.page} onSubmit={e=>{
                  e.preventDefault();
                  applyEventFilter({...lastFilter.current,page:Number(new FormData(e.currentTarget).get("page"))-1});
                }}>
                  <label>Page<input title="Type a page number and press Enter" aria-label="Go to page" name="page" type="number" min={1} max={Math.max(1,Math.ceil(eventPage.total/eventPage.page_size))} required defaultValue={eventPage.page+1}/></label>
                </form>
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
              <aside key={sourceRecord.event_id} className="source-panel source-panel-modern">
                <div className="source-panel-head">
                  <div>
                    {isMft(sourceRecord.table) ? <h3>MFT record {String(sourceRecord.fields.record_number ?? "")}</h3> : <h3>{heading(sourceRecord.table,sourceRecord.fields)}</h3>}
                  </div>
                  <button
                    className="source-time-toggle"
                    aria-pressed={originalTimes}
                    onClick={() => setOriginalTimes(!originalTimes)}
                  >
                    {isMft(sourceRecord.table) ? "Full precision" : "Original times"}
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
                {sourceRecord.review && (
                  <section className="mac-review" aria-label="Evidence checks">
                    <div><strong>{sourceRecord.fields.kind === "macos_fsevent" ? "Related activity" :
                      sourceRecord.table === "macos_files" ? "File activity and Trash" :
                      sourceRecord.table === "macos_network" || sourceRecord.fields.network_kind ? "Networks and external devices" :
                      sourceRecord.table === "macos_access" || sourceRecord.fields.access_kind ? "Terminal and remote access" :
                      sourceRecord.table === "macos_apps" || sourceRecord.fields.security_type ? "Application evidence" :
                      ["browser_context", "browser_visits", "browser_downloads", "macos_web"].includes(sourceRecord.table) ? "Activity evidence" :
                      sourceRecord.table === "macos_startup" || String(sourceRecord.fields.kind).endsWith("_hook") ? "Startup evidence" :
                      sourceRecord.table === "macos_records" ? "Audit outcome" : "Event time"}</strong>
                      <span data-state={sourceRecord.review.confidence}>{sourceRecord.review.confidence}</span></div>
                    <p>{sourceRecord.review.reason}</p>
                    {sourceRecord.review.activity?.length && (
                      <ul className="trash-activity" aria-label="File operations">
                        {sourceRecord.review.activity.map((action) => (
                          <li key={action.label}>
                            <strong>{action.label}</strong>
                            <span data-state={action.confidence}>{action.confidence}</span>
                            <span>{originalTimes ? action.time : <UtcText text={action.time} />}</span>
                          </li>
                        ))}
                      </ul>
                    )}
                    {sourceRecord.review.details.map((line, index) => <p key={index}>
                      {originalTimes ? line : <UtcText text={line} />}</p>)}
                    {sourceRecord.review.links.map((link) => (
                      <button type="button" key={link.event_id} onClick={() => inspectEvent(link.event_id)}>
                        <strong>{link.role}<ChevronRight size={14} /></strong>
                        <span>{originalTimes ? link.summary : <UtcText text={link.summary} />}</span>
                      </button>
                    ))}
                  </section>
                )}
                {isMft(sourceRecord.table) ? (
                  <MftDetails table={sourceRecord.table} fields={sourceRecord.fields}
                    mft={sourceRecord.mft} database={readablePath(sourceRecord.database)}
                    reference={sourceRecord.row_reference} original={originalTimes} />
                ) : (
                  <RecordDetails key={sourceRecord.event_id} table={sourceRecord.table} fields={sourceRecord.fields}
                    database={readablePath(sourceRecord.database)}
                    reference={sourceRecord.row_reference} original={originalTimes} />
                )}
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
                  {relationships ? `${relationships.length.toLocaleString()} of ${overview?.relationships?.toLocaleString()??"–"} relationships` : "Loading relationships…"}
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
                <div className="graph-loading"><Feedback tone="error">{edgeError}</Feedback></div>
              ) : !relationships ? (
                <div className="graph-loading"><Feedback compact tone="progress">Loading relationships…</Feedback></div>
              ) : !relationships.length ? (
                <div className="graph-loading">
                  <Feedback compact tone="info">No relationships found. Report opens when parsed evidence links
                  a user to a host, a profile to a file, or a process to a path.</Feedback>
                </div>
              ) : (
                <Suspense fallback={<div className="graph-loading">Building graph…</div>}>
                  <GraphView onEvents={(edge,direct)=>related(direct?
                    {edge,context:edge.source_value+" → "+edge.target_value}:
                    {search:edge.target_value})} relationships={relationships} snapshot={graphState} initial={graphResume.current} />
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
                    <button disabled={busy} onClick={()=>void exportTimeline()}>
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
        {view !== "image" && view !== "evidence" && view !== "jobs" && caseAction === "none" && feedback}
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

import { useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  ArrowDownToLine,
  BookOpen,
  Check,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  CircleAlert,
  CircleHelp,
  Copy,
  Database,
  FileCode2,
  FolderOpen,
  HardDrive,
  History,
  LoaderCircle,
  LockKeyhole,
  NotebookPen,
  Play,
  Save,
  SquareTerminal,
  Search,
  Square,
  X,
} from "lucide-react";
import { pickPath } from "./PathPicker";
import { imageExtensions } from "./ImageExplorer";
import { Feedback, type Notice } from "./Feedback";
import { UtcTime } from "./UtcTime";
import { LabEditor } from "./LabEditor";
import {
  commandHint,
  defaultLanguage,
  extensions,
  fieldLabel,
  findingText,
  languages,
  scriptLanguage,
  searchRows,
  sourceLabel,
  templates,
  validRun,
  type Data,
  type Language,
  type Run,
} from "./labModel";
import "./ScriptLab.css";
import "./LabTerminal.css";
import { LabTerminal } from "./LabTerminal";
import { bestVolume, mapRoot, preferredShell, type Layout, type PathItem } from "./labPaths";
type Source = { path: string; image: boolean };
type Props = {
  target?: import("./ImageExplorer").FolderTarget;
  casePath: string;
  active: boolean;
  evidence: string;
  image?: string;
  os?: string;
  ready: boolean;
  openUpdates: () => void;
  busy: boolean;
  working: (v: boolean) => void;
  onNote: (text: string) => void;
};
type Pane = "templates" | "history" | "help";
type Reply = { entry: Run; result: Data | null };
const num = (n: number) => n.toLocaleString("en-US");
const names = Object.keys(languages) as Language[];
const fmt = (ms: number) => (ms < 1000 ? ms + " ms" : (ms / 1000).toFixed(1) + " s");
const pageSize = 50;
const snip = (s: string) => (s.length > 180 ? s.slice(0, 180) + "…" : s);

function Output({
  reply,
  save,
  note,
}: {
  reply: Reply;
  save: (rows: string[][]) => void;
  note: (text: string) => void;
}) {
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(0);
  const [opened, setOpened] = useState<number>();
  const [copied, setCopied] = useState(false);
  const [details, setDetails] = useState(false);
  const { entry, result: data } = reply;
  const rows = useMemo(() => searchRows(data?.rows ?? [], query), [data, query]);
  const max = Math.max(1, Math.ceil(rows.length / pageSize));
  const start = page * pageSize;
  const row = opened === undefined ? undefined : rows[opened];
  const selected = row && data ? findingText(entry, data.columns, row) : "";
  return (
    <>
      <div className="sl-result-bar">
        <strong>Results</strong>
        {data && !entry.error && (
          <span className="sl-total">
            {num(rows.length)}
            {data.more ? " shown" : ""}
          </span>
        )}
        <button className="sl-detail" aria-expanded={details} onClick={() => setDetails(!details)}>
          {entry.error ? (
            <CircleAlert className="sl-error" size={14} />
          ) : data?.skipped || data?.more || data?.diagnostics || data?.time_notice ? (
            <CircleAlert className="sl-amber" size={14} />
          ) : (
            <Check size={14} />
          )}
          {entry.error ? "Run details" : fmt(entry.elapsed)}
          <ChevronDown size={13} />
        </button>
        <span className="sl-space" />
        {data && data.rows.length > 0 && (
          <>
            <label className="sl-filter">
              <Search size={14} />
              <input
                placeholder="Filter rows"
                aria-label="Filter results"
                value={query}
                onChange={(e) => {
                  setQuery(e.target.value);
                  setOpened(undefined);
                  setPage(0);
                }}
              />
            </label>
            <button
              disabled={!rows.length}
              onClick={() => save([data.columns, ...rows])}
              title="Export all filtered preview rows to the case OUTPUT folder"
            >
              <ArrowDownToLine size={14} />
              Export CSV
            </button>
          </>
        )}
      </div>
      {entry.save_error && (
        <Feedback compact tone="warning">
          Could not save run history. {entry.save_error}
        </Feedback>
      )}
      {details && (
        <div className="sl-meta">
          <span>{sourceLabel(entry)}</span>
          <span>
            {languages[entry.language]} · <UtcTime value={entry.started} /> · {fmt(entry.elapsed)}
          </span>
          <span>
            Script SHA-256 <code>{entry.sha256}</code>
          </span>
          {entry.preview_sha256 && (
            <span>
              Preview SHA-256 <code>{entry.preview_sha256}</code>
            </span>
          )}
          {data && entry.language !== "sql" && (
            <span>
              {num(data.checked)} entries listed · {num(data.matched)} output rows · {num(data.excluded)}{" "}
              links, special or deleted entries excluded
            </span>
          )}
          <pre>{entry.code}</pre>
        </div>
      )}
      {entry.error && (
        <Feedback tone={entry.error === "Stopped by analyst." ? "info" : "error"}>{entry.error}</Feedback>
      )}
      {data && (
        <>
          {data.diagnostics && (
            <details className="sl-warnings">
              <summary>Script messages</summary>
              <pre>{data.diagnostics}</pre>
            </details>
          )}
          {data.time_notice && (
            <details className="sl-warnings">
              <summary>Local file times · UTC unavailable</summary>
              {data.time_notice}
            </details>
          )}
          {(data.skipped > 0 || data.excluded > 0) && (
            <details className="sl-warnings">
              <summary>
                {data.skipped > 0
                  ? "Partial search · " + num(data.skipped) + " unreadable"
                  : "Source coverage"}
                {data.excluded > 0 && " · " + num(data.excluded) + " excluded"}
              </summary>
              {data.access_log && (
                <p>
                  Access log in this case <code>{data.access_log}</code>
                </p>
              )}
              {data.access_error && (
                <p className="sl-error">Couldn’t save the full access log. {data.access_error}</p>
              )}
              {data.warnings.map((w, i) => (
                <div key={i}>
                  <bdi>{w}</bdi>
                </div>
              ))}
              {data.exclusions?.map((w, i) => (
                <div key={i}>
                  <bdi>{w}</bdi>
                </div>
              ))}
            </details>
          )}
          {data.more && (
            <Feedback compact tone="warning">
              Output limited. Only the first {num(data.rows.length)} rows are shown and available for export.
              Narrow your search for the rest.
            </Feedback>
          )}
          <div className="sl-grid">
            {row ? (
              <div className="sl-selected">
                <div className="sl-inline">
                  <button onClick={() => setOpened(undefined)}>
                    <ChevronLeft size={15} />
                    Results
                  </button>
                  <span className="sl-space" />
                  <button
                    onClick={() => {
                      void navigator.clipboard
                        .writeText(selected)
                        .then(() => setCopied(true))
                        .catch(() => setCopied(false));
                    }}
                  >
                    <Copy size={14} />
                    {copied ? "Copied" : "Copy"}
                  </button>
                  <button
                    onClick={() => note(selected)}
                    title="Append this row and its script hash to the current finding draft"
                  >
                    <NotebookPen size={15} />
                    Add to finding notes
                  </button>
                </div>
                {data.columns.map((c, i) => (
                  <div className="sl-pair" key={i}>
                    <span>{Object.hasOwn(fieldLabel, c) ? fieldLabel[c] : c}</span>
                    <bdi>{row[i] || "—"}</bdi>
                  </div>
                ))}
              </div>
            ) : entry.error ? null : rows.length === 0 ? (
              <p className="sl-empty">{query ? "No rows match this filter." : "No matching rows."}</p>
            ) : (
              <table aria-label="Script results">
                <thead>
                  <tr>
                    <th aria-label="Row"></th>
                    {data.columns.map((c, i) => (
                      <th key={i} title={c}>
                        {Object.hasOwn(fieldLabel, c) ? fieldLabel[c] : c}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {rows.slice(start, start + pageSize).map((r, i) => (
                    <tr
                      key={start + i}
                      onClick={() => {
                        setOpened(start + i);
                        setCopied(false);
                      }}
                    >
                      <td>
                        <button title="Inspect row" aria-label={"Inspect row " + (start + i + 1)}>
                          <ChevronRight size={14} />
                        </button>
                      </td>
                      {r.map((v, k) => (
                        <td title={snip(v)} key={k}>
                          <bdi>
                            {/^(LastWriteTime|LastAccessTime|CreationTime|timestamp_utc)$/.test(
                              data.columns[k],
                            ) ? (
                              <UtcTime value={v} />
                            ) : (
                              snip(v) || "—"
                            )}
                          </bdi>
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
          {!row && max > 1 && (
            <div className="sl-pages">
              <button disabled={!page} onClick={() => setPage(page - 1)}>
                <ChevronLeft size={14} />
                Previous
              </button>
              {page + 1} / {max}
              <button disabled={page + 1 === max} onClick={() => setPage(page + 1)}>
                Next
                <ChevronRight size={14} />
              </button>
            </div>
          )}
        </>
      )}
    </>
  );
}

export default function ScriptLab({
  target,
  casePath,
  active,
  evidence,
  image,
  os,
  ready,
  openUpdates,
  busy,
  working,
  onNote,
}: Props) {
  const key = "vamphunt:lab-draft:" + casePath;
  const [restored] = useState(() => {
    try {
      return JSON.parse(localStorage.getItem(key) || "null");
    } catch {
      return null;
    }
  });
  const [lang, setLang] = useState<Language>(() =>
    names.includes(restored?.lang) ? restored.lang : defaultLanguage(navigator.platform),
  );
  const [drafts, setDrafts] = useState(
    () =>
      Object.fromEntries(
        names.map((name) => [
          name,
          typeof restored?.drafts?.[name] === "string" ? restored.drafts[name] : templates(name)[0].code,
        ]),
      ) as Record<Language, string>,
  );
  useEffect(() => {
    function save() {
      try {
        const changed = names.filter((name) => drafts[name] !== templates(name)[0].code);
        if (!changed.length) localStorage.removeItem(key);
        else
          localStorage.setItem(
            key,
            JSON.stringify({ lang, drafts: Object.fromEntries(changed.map((name) => [name, drafts[name]])) }),
          );
      } catch {
        setNotice({ tone: "error", text: "Draft storage unavailable. Save a copy before closing the case." });
      }
    }
    const timer = setTimeout(save, 350);
    window.addEventListener("vamphunt:save", save);
    window.addEventListener("pagehide", save);
    return () => {
      clearTimeout(timer);
      window.removeEventListener("vamphunt:save", save);
      window.removeEventListener("pagehide", save);
    };
  }, [key, drafts, lang]);
  const [revision, setRevision] = useState(0);
  const [override, setOverride] = useState<Source>();
  const source = override ?? { path: image || evidence, image: !!image };
  useEffect(() => {
    setOverride(undefined);
    setDiskError("");
    setDisk(undefined);
  }, [image, evidence]);
  const [disk, setDisk] = useState<Layout & { path: string; image: boolean }>();
  const [rootIndex, setRoot] = useState(0);
  const [drive, setDrive] = useState("");
  const [terminal, setTerminal] = useState(false);
  const manual = useRef(false);
  useEffect(() => {
    manual.current = !!restored && !target;
  }, [source.path, source.image]);
  const [original, setOriginal] = useState(false);
  const [volume, setVolume] = useState(-1);
  const [diskError, setDiskError] = useState("");
  const [retry, refresh] = useState(0);
  const [answer, setReply] = useState<Reply>();
  const [runs, setRuns] = useState<Run[]>([]);
  const [notice, setNotice] = useState<Notice>();
  const [pane, setPane] = useState<Pane>("templates");
  const dialog = useRef<HTMLDialogElement>(null);
  const [job, setJob] = useState("");
  const [stopping, setStopping] = useState(false);
  const [elapsed, setElapsed] = useState(0);
  const jobRef = useRef("");
  const [split, setSplit] = useState(44);
  const layout = useRef<HTMLDivElement>(null);
  const sql = lang === "sql";
  const [runtime, setRuntime] = useState<{ ready: boolean; message?: string }>();
  useEffect(() => {
    if (!active || sql) return;
    let live = true;
    const check = () =>
      invoke<{ ready: boolean; message?: string }>("lab_runtime", { pack: null })
        .then((v) => {
          if (live) setRuntime(v);
        })
        .catch((e) => {
          if (live) setRuntime({ ready: false, message: String(e) });
        });
    void check();
    window.addEventListener("lab-runtime", check);
    return () => {
      live = false;
      window.removeEventListener("lab-runtime", check);
    };
  }, [active, sql]);
  const code = drafts[lang];
  const hint = useMemo(() => commandHint(lang, code), [lang, code]);

  const isImage = !sql && source.image;
  const layoutReady = !!disk && disk.path === source.path && disk.image === source.image;
  const volumes = isImage && layoutReady ? disk?.volumes : undefined;
  const partition = volumes?.[volume];
  const roots = (layoutReady ? (partition?.roots ?? disk?.roots) : undefined) ?? [];
  const [start, setStart] = useState<{
    path: string;
    selection: string;
    volume: number;
    root: number;
    parts: string[];
    token: string;
  }>();
  const consumed = useRef("");
  const location =
    terminal &&
    start &&
    start.path === source.path &&
    start.selection === disk?.selection &&
    start.volume === volume &&
    start.root === rootIndex
      ? start
      : undefined;
  const mount = {
    ...mapRoot(roots, roots[rootIndex], drive, override ? undefined : os, partition?.filesystem),
    start: location?.parts,
  };
  const osHint = mount.system;
  const options = templates(lang, osHint);
  const shell = lang !== "python" && !sql;
  const mapped = shell && (!original || terminal);
  const mountId = JSON.stringify([casePath, source.path, disk?.selection, volume, lang, mount]);
  useEffect(() => {
    if (!layoutReady || manual.current || job || sql) return;
    const next = preferredShell(osHint);
    if (next) setLang(next);
  }, [layoutReady, osHint, job, sql]);
  function selectRoot(i: number) {
    setStart(undefined);
    setRoot(i);
    setDrive("");
    setReply(undefined);
  }
  useEffect(() => {
    if (!target || !active || consumed.current === target.token || job) return;
    if (source.path !== target.source || !source.image || !override) {
      setOverride({ path: target.source, image: true });
      setDisk(undefined);
      setDiskError("");
      if (sql) change("powershell");
      return;
    }
    if (sql) {
      change("powershell");
      return;
    }
    if (!layoutReady) return;
    consumed.current = target.token;
    const part = disk.volumes?.[target.volume];
    if (
      !target.selection ||
      disk.selection !== target.selection ||
      !part ||
      part.folder !== target.folder ||
      part.issue
    ) {
      setDiskError("The image or volume changed. Reopen the folder in Image explorer.");
      return;
    }
    const available = part.roots ?? [];
    let index = 0,
      length = -1;
    available.forEach((r, i) => {
      const items = r.path ? r.path.split("/") : [];
      if (items.length > length && items.every((v, j) => target.parts[j] === v)) {
        length = items.length;
        index = i;
      }
    });
    if (length < 0) {
      setDiskError("This folder is outside the available evidence roots.");
      return;
    }
    const mapped = mapRoot(available, available[index], "", undefined, part.filesystem);
    setVolume(target.volume);
    selectRoot(index);
    setStart({
      path: target.source,
      volume: target.volume,
      root: index,
      selection: target.selection,
      parts: target.parts.slice(length),
      token: target.token,
    });
    change(preferredShell(mapped.system) ?? "bash");
    setTerminal(true);
  }, [target, source.image, source.path, layoutReady, disk, job, active, override, sql]);
  const reply =
    answer &&
    answer.entry.language === lang &&
    (sql || (answer.entry.source === source.path && answer.entry.volume === (isImage ? volume : null)))
      ? answer
      : undefined;
  const waiting = !sql && !!source.path && !layoutReady && !diskError;
  const blocked =
    waiting ||
    !!(!sql && diskError) ||
    (!sql && !runtime?.ready) ||
    (sql ? !ready : !source.path || (source.image && (!volumes?.[volume] || !!volumes[volume].issue)));
  const disabled = busy || !!job || blocked || !code.trim();
  const fail = (e: unknown) => setNotice({ tone: "error", text: String(e) });
  useEffect(() => {
    let live = true;
    invoke<Run[]>("lab_history", { casePath })
      .then((history) => {
        if (live && Array.isArray(history)) setRuns(history.filter(validRun));
      })
      .catch((e) => {
        if (live) fail(e);
      });
    return () => {
      live = false;
      if (jobRef.current) void invoke("stop_lab", { run: jobRef.current }).catch(() => {});
    };
  }, [casePath]);
  useEffect(() => {
    if (!active || sql || !source.path || layoutReady) return;
    if (!override && /^[\\/]{2}/.test(source.path)) {
      setDiskError("Select this network source with Folder or Disk image to open it.");
      return;
    }
    let live = true;
    setDiskError("");
    const timer = setTimeout(() => {
      invoke<Layout>("lab_layout", { probe: { source: source.path, image: source.image } })
        .then((d) => {
          if (!live) return;
          setDisk({ ...d, ...source });
          const index = d.volumes ? bestVolume(d.volumes) : -1;
          setVolume(index);
          selectRoot(0);
          if (source.image && index < 0)
            setDiskError(
              d.volumes?.map((v) => v.folder + " · " + v.issue).join("  ") ||
                "This image has no readable file system. Check it in Image explorer.",
            );
        })
        .catch((e) => {
          if (live) setDiskError(String(e));
        });
    }, 0);
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [source.path, source.image, active, sql, retry, layoutReady, override]);
  useEffect(() => {
    setReply(undefined);
    setNotice(undefined);
  }, [source.path, source.image, volume]);
  useEffect(() => {
    if (!job) return;
    const t = Date.now();
    setElapsed(0);
    const timer = setInterval(() => setElapsed(Math.floor((Date.now() - t) / 1000)), 1000);
    return () => clearInterval(timer);
  }, [job]);
  async function run(script = code, session?: string) {
    if (blocked || busy || !script.trim() || jobRef.current) return;
    const id = crypto.randomUUID();
    jobRef.current = id;
    setJob(id);
    working(true);
    setStopping(false);
    setNotice(undefined);
    if (!session) setReply(undefined);
    try {
      const answer = await invoke<Reply>("run_lab", {
        run: id,
        job: {
          case: casePath,
          language: lang,
          source: sql ? "" : source.path,
          code: script,
          mount: mapped ? mount : null,
          terminal: session ?? null,
          volume: isImage ? volume : null,
          volume_folder: isImage ? volumes?.[volume]?.folder : null,
          selection: isImage ? disk?.selection : null,
        },
      });
      if (!session) setReply(answer);
      if (!answer.entry.save_error) setRuns((prev) => [answer.entry, ...prev].slice(0, 40));
      return answer;
    } catch (e) {
      fail(e);
    } finally {
      jobRef.current = "";
      setJob("");
      working(false);
    }
  }
  async function stop() {
    if (!job) return;
    setStopping(true);
    try {
      await invoke("stop_lab", { run: job });
    } catch (e) {
      setStopping(false);
      fail(e);
    }
  }
  function change(next: Language) {
    manual.current = true;
    if (next === "python" || next === "sql") setTerminal(false);
    setLang(next);
    setReply(undefined);
    setNotice(undefined);
  }
  function replace(next: Language, text: string) {
    if (job) return;
    if (drafts[next] !== text && drafts[next].trim() && drafts[next] !== templates(next)[0].code) {
      backup.current = { language: next, code: drafts[next] };
      setUndo(true);
    } else {
      backup.current = undefined;
      setUndo(false);
    }
    setTerminal(false);
    change(next);
    setDrafts((old) => ({ ...old, [next]: text }));
    setRevision((r) => r + 1);
    dialog.current?.close();
  }
  const backup = useRef<{ language: Language; code: string }>();
  const [undo, setUndo] = useState(false);
  function show(value: Pane) {
    setPane(value);
    dialog.current?.showModal();
  }
  async function browse(image: boolean) {
    try {
      const path = await pickPath({
        title: image ? "Select a disk image" : "Select a collected folder",
        extensions: image ? imageExtensions : undefined,
        initial: source.path,
      });
      if (path) {
        setDisk(undefined);
        setDiskError("");
        setOverride({ path, image });
        setReply(undefined);
      }
    } catch (e) {
      fail(e);
    }
  }
  async function openFile() {
    try {
      const path = await pickPath({
        title: "Open a script",
        extensions: Object.values(extensions),
        initial: casePath + (casePath.startsWith("/") ? "/OUTPUT" : "\\OUTPUT"),
      });
      if (!path) return;
      const language = scriptLanguage(path);
      if (!language) throw new Error("Open a .ps1, .sh, .zsh, .py or .sql file.");
      const text = await invoke<string>("lab_open", { path });
      if (!jobRef.current) replace(language, text);
    } catch (e) {
      fail(e);
    }
  }
  async function save(rows?: string[][]) {
    try {
      const path = await invoke<string>("lab_export", {
        casePath,
        source: sql ? "" : source.path,
        kind: rows ? "csv" : extensions[lang],
        script: rows ? null : code,
        rows: rows ?? null,
      });
      setNotice({ tone: "success", text: "Saved in the case folder · " + path });
    } catch (e) {
      fail(e);
    }
  }
  function note(text: string) {
    onNote(text);
    setNotice({
      tone: "success",
      text: "Added to the finding draft in Report. Select supporting events in Event explorer before saving the finding.",
    });
  }
  function resize(y: number) {
    const box = layout.current?.getBoundingClientRect();
    if (!box) return;
    setSplit(Math.max(24, Math.min(70, ((y - box.top) * 100) / box.height)));
  }

  return (
    <section className="sl" hidden={!active} aria-label="Script Lab">
      <div className="sl-top">
        <h2>Script Lab</h2>
        <span className="sl-lock">
          <LockKeyhole size={13} />
          {sql
            ? "Read-only SQL"
            : runtime?.ready
              ? "Isolated VM"
              : runtime
                ? "Setup required"
                : "Checking VM"}
        </span>
        <div className="sl-tabs sl-modes" role="group" aria-label="Workspace">
          <button aria-pressed={!terminal} disabled={!!job} onClick={() => setTerminal(false)}>
            <FileCode2 />
            Editor
          </button>
          <button
            aria-pressed={terminal}
            disabled={!!job}
            onClick={() => {
              if (!shell) change(preferredShell(osHint) ?? defaultLanguage(navigator.platform));
              setTerminal(true);
            }}
          >
            <SquareTerminal />
            Terminal
          </button>
        </div>
        <span className="sl-space" />
        <button onClick={() => show("templates")} disabled={!!job}>
          <BookOpen />
          Templates
        </button>
        <button onClick={() => show("history")} disabled={!!job}>
          <History />
          History
        </button>
        <button
          className="sl-icon"
          onClick={() => show("help")}
          title="Script Lab help"
          aria-label="Script help"
        >
          <CircleHelp />
        </button>
      </div>
      <div className="sl-source">
        {sql ? (
          <>
            <Database />
            <span>Parsed case data</span>
            <code>events · entities · relationships</code>
          </>
        ) : (
          <>
            {isImage ? <HardDrive /> : <FolderOpen />}
            <span className="sl-var">
              {lang === "python"
                ? "vh.evidence"
                : mapped
                  ? lang === "powershell"
                    ? mount.drive + ":\\"
                    : "/"
                  : "$Evidence"}
            </span>
            <bdi className="sl-path" title={source.path}>
              <span>{source.path || "Select a source"}</span>
            </bdi>
            {isImage && volumes && volume >= 0 && (
              <label className="sl-select">
                <select
                  aria-label="Volume"
                  value={volume}
                  disabled={!!job}
                  onChange={(e) => {
                    setVolume(Number(e.target.value));
                    selectRoot(0);
                  }}
                >
                  {volumes.map((v, i) => (
                    <option key={i} value={i} disabled={!!v.issue}>
                      {v.folder} · {v.filesystem}
                      {v.label ? " · " + v.label : ""}
                      {v.issue ? " · " + v.issue : ""}
                    </option>
                  ))}
                </select>
                <ChevronDown />
              </label>
            )}
            {waiting && <LoaderCircle className="scan-spinner" />}
            {layoutReady && osHint !== "Unknown" && <span className="sl-os">{osHint}</span>}
            {override && (
              <button
                title="Use the path from Evidence"
                disabled={!!job}
                onClick={() => {
                  setOverride(undefined);
                  setDiskError("");
                  setDisk(undefined);
                }}
              >
                Use case
              </button>
            )}
            <button disabled={!!job} onClick={() => void browse(false)}>
              Folder
            </button>
            <button disabled={!!job} onClick={() => void browse(true)}>
              Disk image
            </button>
          </>
        )}
      </div>
      {!sql && runtime && !runtime.ready && (
        <Feedback compact tone="warning">
          {runtime.message} <button onClick={openUpdates}>Open Updates</button>
        </Feedback>
      )}
      {hint && !job && !terminal && (
        <Feedback compact tone="warning">
          {hint}
        </Feedback>
      )}
      {sql && !ready && (
        <Feedback compact tone="info">
          Parse evidence to query case data. File searches work before parsing.
        </Feedback>
      )}
      {!sql && diskError && (
        <Feedback compact tone="error">
          {diskError}{" "}
          <button
            onClick={() => {
              setDisk(undefined);
              refresh((v) => v + 1);
            }}
          >
            Retry
          </button>
        </Feedback>
      )}
      {notice && (
        <Feedback compact tone={notice.tone} onDismiss={() => setNotice(undefined)}>
          {notice.text}
        </Feedback>
      )}
      {shell && layoutReady && !diskError && (
        <div className="sl-mapping">
          <span>Evidence root</span>
          <label className="sl-select">
            <select
              aria-label="Evidence root"
              disabled={!!job || !mapped}
              value={mapped ? rootIndex : roots.findIndex((r) => r.path === "")}
              onChange={(e) => selectRoot(Number(e.target.value))}
            >
              {roots.map((r, i) => (
                <option key={i} value={i}>
                  {r.path || (source.image ? "Volume root" : "Folder root")}
                </option>
              ))}
            </select>
            <ChevronDown />
          </label>
          <span>as</span>
          {lang === "powershell" && mapped ? (
            <label className="sl-select">
              <select
                title="Temporary drive inside Script Lab"
                aria-label="Drive letter"
                disabled={!!job}
                value={mount.drive}
                onChange={(e) => {
                  setDrive(e.target.value);
                  setReply(undefined);
                }}
              >
                {Array.from("CDEFGHIJKLMNOPQRSTUVWXYZAB").map((d) => (
                  <option key={d} value={d}>
                    {d}:\
                  </option>
                ))}
              </select>
              <ChevronDown />
            </label>
          ) : (
            <code>{mapped ? "/" : "/evidence"}</code>
          )}
          {lang === "powershell" && mapped && Object.keys(mount.siblings).length > 0 && (
            <span
              title={Object.entries(mount.siblings)
                .map(([d, p]) => d + ": " + p)
                .join("\n")}
            >
              Also {Object.keys(mount.siblings).join(":, ")}:
            </span>
          )}
          <span className="sl-space" />
          {mapped && lang !== "powershell" && (
            <span
              className="sl-runtime-paths"
              title="The runtime reserves system paths for trusted tools. Use $Evidence for the original files."
            >
              VM tools in /bin and /usr
            </span>
          )}
          {!terminal && (
            <label>
              <input
                type="checkbox"
                disabled={!!job}
                checked={original}
                onChange={(e) => {
                  setOriginal(e.target.checked);
                  setReply(undefined);
                }}
              />{" "}
              Original VM paths
            </label>
          )}
        </div>
      )}
      <div
        className={"sl-layout" + (terminal ? " sl-terminal-mode" : "")}
        ref={layout}
        style={{
          gridTemplateRows: terminal
            ? "minmax(0,1fr)"
            : "minmax(138px, " + split + "%) 8px minmax(120px, 1fr)",
        }}
      >
        <div className="sl-code">
          <div className="sl-tools">
            <div className="sl-tabs" role="group" aria-label="Language">
              {names.map((l) => (
                <button key={l} disabled={!!job} aria-pressed={lang === l} onClick={() => change(l)}>
                  {languages[l]}
                </button>
              ))}
            </div>
            <span className="sl-space" />
            {terminal ? (
              <span className="sl-offline">
                <LockKeyhole />
                Read-only evidence · Network off
              </span>
            ) : (
              <>
                {undo && (
                  <button
                    disabled={!!job}
                    onClick={() => {
                      const b = backup.current;
                      if (b) replace(b.language, b.code);
                      setUndo(false);
                    }}
                  >
                    Restore draft
                  </button>
                )}
                <button
                  onClick={() => void openFile()}
                  disabled={!!job}
                  title="Open an existing .ps1, .sh, .zsh, .py or .sql file"
                >
                  <FolderOpen />
                  Open
                </button>
                <button
                  disabled={!!job || !code.trim()}
                  onClick={() => void save()}
                  title="Save a new script in the case OUTPUT folder"
                >
                  <Save />
                  Save
                </button>
                {job ? (
                  <button className="sl-stop" disabled={stopping} onClick={() => void stop()}>
                    <Square />
                    {stopping ? "Stopping" : "Stop"}
                  </button>
                ) : (
                  <button
                    className="sl-run"
                    title="Run script (Ctrl+Enter)"
                    onClick={() => void run()}
                    disabled={disabled}
                  >
                    <Play />
                    Run <kbd>Ctrl ↵</kbd>
                  </button>
                )}
              </>
            )}
          </div>
          {terminal ? (
            <LabTerminal
              key={mountId + (location?.token ?? "")}
              mount={mount}
              active={active}
              execute={run}
              files={(query) =>
                invoke<PathItem[]>("lab_layout", {
                  probe: {
                    source: source.path,
                    image: source.image,
                    completion: {
                      ...query,
                      language: lang,
                      volume: isImage ? volume : null,
                      volume_folder: partition?.folder,
                      selection: disk?.selection,
                    },
                  },
                })
              }
              language={lang}
              busy={busy}
              running={!!job}
              stop={() => void stop()}
              blocked={blocked}
              elapsed={elapsed}
            />
          ) : (
            <>
              <LabEditor
                key={lang + revision}
                initial={code}
                language={lang}
                visible={active}
                onEdit={(v) => setDrafts((d) => ({ ...d, [lang]: v }))}
                run={() => void run()}
              />
              <div className="sl-status">
                <span>
                  {sql
                    ? "Read-only SQL"
                    : !runtime
                      ? "Preparing and verifying the VM…"
                      : runtime.ready
                        ? "Linux x64 · Evidence read-only · Network off"
                        : "VM unavailable"}
                </span>
                <span className="sl-space" />
                <span>
                  {reply && code !== reply.entry.code ? "Edited since last run · " : ""}
                  {code.includes("\n") ? code.split("\n").length + " lines" : "1 line"}
                </span>
              </div>
            </>
          )}
        </div>
        {!terminal && (
          <>
            <div
              className="sl-split"
              role="separator"
              tabIndex={0}
              aria-label="Resize results"
              aria-orientation="horizontal"
              aria-valuenow={Math.round(split)}
              aria-valuemin={24}
              aria-valuemax={70}
              onPointerDown={(e) => e.currentTarget.setPointerCapture(e.pointerId)}
              onPointerMove={(e) => {
                if (e.currentTarget.hasPointerCapture(e.pointerId)) resize(e.clientY);
              }}
              onDoubleClick={() => setSplit(44)}
              onKeyDown={(e) => {
                if (e.key === "ArrowDown" || e.key === "ArrowUp") {
                  e.preventDefault();
                  setSplit((s) => Math.max(24, Math.min(70, s + (e.key === "ArrowDown" ? 4 : -4))));
                }
              }}
            />
            <div className="sl-output">
              {reply ? (
                <Output reply={reply} save={(r) => void save(r)} note={note} />
              ) : (
                <>
                  <div className="sl-result-bar">
                    <strong>Results</strong>
                  </div>
                  <div className="sl-empty" role="status">
                    {job ? (
                      <>
                        <LoaderCircle className="scan-spinner" />
                        {sql
                          ? "Querying case data"
                          : elapsed < 5
                            ? "Starting isolated VM"
                            : "Running in isolated VM"}{" "}
                        · {elapsed}s
                      </>
                    ) : (
                      <>
                        <FileCode2 />
                        <span>
                          {sql
                            ? "Run the query to see matching rows."
                            : "Run the script or choose a template."}
                        </span>
                      </>
                    )}
                  </div>
                </>
              )}
            </div>
          </>
        )}
      </div>
      <dialog
        className="sl-dialog"
        ref={dialog}
        aria-labelledby="sl-heading"
        onClick={(e) => {
          if (e.target === dialog.current) dialog.current.close();
        }}
      >
        <div className="sl-dialog-body">
          <div className="sl-inline">
            <strong id="sl-heading">
              {pane === "templates"
                ? languages[lang] + " templates"
                : pane === "history"
                  ? "Run history"
                  : "Script help"}
            </strong>
            <span className="sl-space" />
            <button onClick={() => dialog.current?.close()} aria-label="Close">
              <X />
            </button>
          </div>
          {pane === "templates" && (
            <>
              <p>Choose a script to load it in the editor. Review the path before running it.</p>
              {options.map((t) => (
                <button key={t.title} className="sl-item" onClick={() => replace(lang, t.code)}>
                  <span>
                    <strong>{t.title}</strong>
                    {t.os && <em>{t.os}</em>}
                    <small>{t.description}</small>
                  </span>
                  <ChevronRight />
                </button>
              ))}
            </>
          )}
          {pane === "history" && (
            <>
              <p>
                {runs.length
                  ? "Open a previous script in the editor. It will use the current source."
                  : "No saved runs in this case."}
              </p>
              {runs.map((r, index) => (
                <button
                  className="sl-item"
                  key={r.started + index}
                  onClick={() => replace(r.language, r.code)}
                >
                  <span>
                    <strong>
                      {languages[r.language]} · <UtcTime value={r.started} />
                    </strong>
                    <small>{sourceLabel(r)}</small>
                    {r.access_log && <small>{r.access_log}</small>}
                    <code>{snip(r.code.split("\n")[0])}</code>
                    <small>
                      {r.error ||
                        (r.more ? "Preview limited · " : "") +
                          (r.more && r.language === "sql"
                            ? "More rows available"
                            : num(r.matched) + " output rows") +
                          " · " +
                          num(r.skipped) +
                          " skipped"}
                    </small>
                  </span>
                  <ChevronRight />
                </button>
              ))}
            </>
          )}
          {pane === "help" && (
            <div className="sl-help">
              <p>
                Editor runs start in a fresh Linux VM. The terminal keeps your directory and variables until
                you reset it, leave terminal mode, change the source or shell, stop a command or leave it idle
                for 30 minutes. You can use functions, loops, regular expressions and the tools installed in
                the VM. Windows-only modules are unavailable.
              </p>
              <h3>Files</h3>
              <p>
                PowerShell opens the mapped drive. Try <code>cd C:\Windows\Temp</code> and{" "}
                <code>dir -Force</code>. Bash and Zsh start at <code>/</code>. Try <code>cd /var/log</code> or{" "}
                <code>cd /Users</code>. Use the root and drive selectors to correct a mapping. A drive letter
                is a local alias. In Bash and Zsh, bin, sbin, usr, lib, lib64, dev, run, proc, sys, work and
                evidence are reserved. To search the original source including these folders, use{" "}
                <code>$Evidence</code> in PowerShell, Bash and Zsh, or <code>import vh</code> and{" "}
                <code>vh.evidence</code> in Python. Paths outside mapped PowerShell use exact spelling.
                Deleted entries, host links, special files and alternate streams are excluded. Mapped Bash and
                Zsh can follow supported image links inside the selected root.
              </p>
              <p>
                Use <code>/work</code> for temporary files. Each VM discards this directory on exit and has no
                network adapter. Scripts can read the selected evidence and case helpers. Review imported
                scripts before running them.
              </p>
              <h3>Read files directly</h3>
              <p>
                Use <code>vh evtx FILE</code>, <code>vh hive FILE [KEY]</code> or <code>vh plist FILE</code>.
                PowerShell has <code>Read-VHEvtx</code>, <code>Read-VHHive</code> and{" "}
                <code>Read-VHPlist</code>. Python has <code>vh.evtx(path)</code>,{" "}
                <code>vh.hive(path, key)</code> and <code>vh.plist(path)</code>.
              </p>
              <p>
                Search text logs with <code>rg</code> or <code>grep</code>. Other tools include find, file,
                awk, sed, jq, sqlite3, plistutil, hivexml and sha256sum. Bash and Zsh check pipeline failures.
                Use the Search text template to treat a search with no matches as a successful run.
              </p>
              <h3>Case helpers</h3>
              <p>
                PowerShell supplies <code>Get-VHEvent</code>, <code>Get-VHMftRecord</code>,{" "}
                <code>Get-VHRegistry</code>, <code>Get-VHConnection</code>, <code>Get-VHRuleMatch</code> and{" "}
                <code>Get-VHFileHash</code>.
              </p>
              <p>
                Python supplies <code>vh.events()</code>, <code>vh.mft()</code>, <code>vh.registry()</code>,{" "}
                <code>vh.connections()</code>, <code>vh.matches()</code> and <code>vh.file_hash(path)</code>.
                Bash and Zsh use <code>vh events</code>, <code>vh mft</code>, <code>vh registry</code>,{" "}
                <code>vh connections</code>, <code>vh matches</code> and <code>vh hash FILE</code>.
              </p>
              <p>
                Case helpers read the open case, even if you select a different source here. Use the MFT
                helper for the original Standard Information and File Name timestamps. The virtual file system
                uses a 1970 placeholder for missing dates, local FAT times and inode change times. It cannot
                supply original creation times.
              </p>
              <h3>Results and storage</h3>
              <p>
                Return PowerShell objects or print one JSON object per line for columns. Other text appears in
                Output. Preview and CSV cover up to 2,000 rows and about 2.5 MB. Scripts can run for 30
                minutes. SQL uses a read-only connection to events, entities and relationships, with a
                45-second limit.
              </p>
              <p>
                Open scripts up to 256 KiB. Save and Export CSV write to OUTPUT. AUDIT stores the script,
                script hash, source and result summary. Drafts are saved locally on this device. Ctrl+Space
                shows suggestions and Ctrl+Enter runs the script.
              </p>
            </div>
          )}
        </div>
      </dialog>
    </section>
  );
}

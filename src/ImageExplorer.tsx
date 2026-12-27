import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { pickPath } from "./PathPicker";
import {
  ArrowUp,
  ChevronLeft,
  ChevronRight,
  Copy,
  File,
  FileText,
  Folder,
  FolderOpen,
  HardDrive,
  Hash,
  Bookmark,
  Download,
  Link2,
  LoaderCircle,
  LockKeyhole,
  Search,
  Trash2,
  X,
  Binary,
  Layers,
  Check,
} from "lucide-react";
import { UtcTime } from "./UtcTime";
import { Feedback, type Notice } from "./Feedback";
import { imageHint } from "./evidenceFeedback";
import "./ImageExplorer.css";

export const imageExtensions = ["vmdk", "vhd", "vhdx", "avhd", "avhdx", "e01", "ex01", "dd", "raw", "img"];
type Volume = {
  label?: string;
  folder: string;
  filesystem: string;
  size: number;
  offset: number;
  issue?: string;
};
export type FolderTarget = {
  source: string;
  selection: string;
  volume: number;
  folder: string;
  parts: string[];
  token: string;
};
type Disk = { selection: string; format: string; layout: string; size: number; volumes: Volume[] };
type Entry = {
  name: string;
  streams?: { id: number; name: string; size: number }[];
  index: number;
  kind: "folder" | "file" | "link" | "record";
  deleted: boolean;
  size: number | null;
  record: string;
  created?: string;
  accessed?: string;
  modified?: string;
};
type Listing = { rows: Entry[]; count: number; page_size: number };
type Chunk = { data: string; offset: number; size: number; window: number };
type Location = { volume: number; trail: number[] };
type Size = (bytes: number) => string;
const close = (session: string) => void invoke("close_image_browser", { session }).catch(() => {});
const request = <T,>(session: string, request: object) => invoke<T>("browse_image", { session, request });
const num = (n: number) => n.toLocaleString("en-US");
const leaf = (s: string) => s.split(/[\\/]/).pop();
const hex = (n: number, width = 2) => n.toString(16).toUpperCase().padStart(width, "0");
const stamp = (value?: string) => (value ? <UtcTime value={value} /> : "—");

function detectEncoding(raw: string) {
  if (raw.startsWith("\xff\xfe")) return "utf-16le";
  if (raw.startsWith("\xfe\xff")) return "utf-16be";
  let odd = 0,
    even = 0;
  const size = Math.min(1024, raw.length);
  for (let i = 0; i < size; i++)
    if (!raw.charCodeAt(i)) {
      if (i % 2) odd++;
      else even++;
    }
  if (size >= 8 && odd > size * 0.28 && even < size * 0.05) return "utf-16le";
  if (size >= 8 && even > size * 0.28 && odd < size * 0.05) return "utf-16be";
  try {
    new TextDecoder("utf-8", { fatal: true }).decode(
      Uint8Array.from(raw, (c) => c.charCodeAt(0)),
      { stream: true },
    );
    return "utf-8";
  } catch {
    return "windows-1252";
  }
}
function DataView({ chunk, mode, encoding }: { chunk: Chunk; mode: "hex" | "text"; encoding: string }) {
  const [range, setRange] = useState<[number, number]>();
  const [message, setMessage] = useState("");
  const [lo, hi] = range ? [Math.min(...range), Math.max(...range)] : [-1, -1];
  const [columns, setColumns] = useState(() => (window.innerWidth < 1260 ? 8 : 16));
  useEffect(() => {
    const update = () => setColumns(window.innerWidth < 1260 ? 8 : 16);
    window.addEventListener("resize", update);
    return () => window.removeEventListener("resize", update);
  }, []);
  const raw = atob(chunk.data);
  if (!raw) return <div className="ix-note">Empty file</div>;
  const bytes = Uint8Array.from(raw, (c) => c.charCodeAt(0));
  if (mode === "text") {
    const text = new TextDecoder(encoding)
      .decode(bytes)
      .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069]/g, "·");
    return <pre className="ix-text">{text}</pre>;
  }
  const lines = [];
  for (let pos = 0; pos < bytes.length; pos += columns) {
    const part = Array.from(bytes.subarray(pos, pos + columns));
    lines.push(
      <div key={pos}>
        <span>{hex(pos + chunk.offset, 8)}</span>
        {"  "}
        {part.map((n, i) => (
          <b
            key={i}
            data-byte={pos + i}
            className={pos + i >= lo && pos + i <= hi ? "chosen" : undefined}
            onMouseDown={(e) => {
              if (e.button !== 0) return;
              e.preventDefault();
              setMessage("");
              setRange([e.shiftKey && range ? range[0] : pos + i, pos + i]);
            }}
            onMouseEnter={(e) => {
              if (e.buttons === 1 && range) setRange([range[0], pos + i]);
            }}
          >
            {hex(n)}{" "}
          </b>
        ))}
        {" ".repeat(1 + (columns - part.length) * 3)}
        <em>{part.map((n) => (n >= 32 && n <= 126 ? String.fromCharCode(n) : "·")).join("")}</em>
      </div>,
    );
  }
  return (
    <div className="ix-hex">
      <div className="byte-range">
        {range ? (
          <>
            <span>
              0x{hex(chunk.offset + lo, 8)} – 0x{hex(chunk.offset + hi, 8)} · {hi - lo + 1} bytes
            </span>
            <button
              onClick={() =>
                navigator.clipboard
                  .writeText(Array.from(bytes.slice(lo, hi + 1), (n) => hex(n)).join(" "))
                  .then(
                    () => setMessage("Copied"),
                    () => setMessage("Copy failed"),
                  )
              }
            >
              {message || "Copy hex"}
            </button>
            <button onClick={() => setRange(undefined)}>Clear</button>
          </>
        ) : (
          "Drag across bytes or Shift-click to select a range"
        )}
      </div>
      {lines}
    </div>
  );
}

function PreviewBox(props: Omit<Parameters<typeof Preview>[0], "stream" | "onStream">) {
  const [stream, onStream] = useState<number>();
  return <Preview key={stream ?? "main"} {...props} stream={stream} onStream={onStream} />;
}
function Preview({
  session,
  entry,
  location,
  volume,
  dismiss,
  stream,
  onStream,
  marked,
  mark,
}: {
  marked: boolean;
  mark: () => void;
  session: string;
  entry: Entry | null;
  location: Location;
  volume: Volume;
  dismiss: () => void;
  stream?: number;
  onStream: (id?: number) => void;
}) {
  const [offset, setOffset] = useState(0);
  const [jump, setJump] = useState("");
  const [data, setData] = useState<Chunk>();
  const [error, setError] = useState("");
  const [mode, setMode] = useState<"text" | "hex" | null>(entry ? null : "hex");
  const [encoding, setEncoding] = useState("utf-8");
  const [hash, setHash] = useState("");
  const [hashing, setHashing] = useState(false);
  const [copied, setCopied] = useState(false);
  const [saved, setSaved] = useState<Notice>();
  const [picture, setPicture] = useState("");
  const [saving, setSaving] = useState(false);
  const currentStream = entry?.streams?.find((s) => s.id === stream);
  const canRead = !entry || entry.kind === "file" || !!currentStream;
  const total = entry ? (currentStream?.size ?? entry.size ?? 0) : volume.size;
  const index = entry?.index ?? null;
  const { volume: volumeId, trail } = location;
  const pathKey = trail.join("/");
  useEffect(() => {
    if (!canRead) return;
    let active = true;
    setError("");
    setData(undefined);
    request<Chunk>(session, { action: "read", volume: volumeId, trail, index, stream, offset })
      .then((chunk) => {
        if (!active) return;
        setData(chunk);
        if (offset === 0) {
          const raw = atob(chunk.data);
          setEncoding(detectEncoding(raw));
        }
        setMode(
          (m) =>
            m ??
            (detectEncoding(atob(chunk.data)).startsWith("utf-16") ||
            !/[\x00-\x08\x0e-\x1f]/.test(atob(chunk.data))
              ? "text"
              : "hex"),
        );
      })
      .catch((e) => {
        if (active) setError(String(e));
      });
    return () => {
      active = false;
    };
  }, [session, volumeId, pathKey, index, stream, canRead, offset]);
  async function digest() {
    setHashing(true);
    setSaved(undefined);
    try {
      setHash(await request<string>(session, { action: "hash", ...location, index, stream }));
    } catch (e) {
      setSaved({ tone: "error", text: String(e) });
    } finally {
      setHashing(false);
    }
  }
  async function exportFile() {
    if (!entry) return;
    setSaving(true);
    setSaved(undefined);
    try {
      const value = await invoke<string | null>("save_image_file", {
        session,
        file: {
          ...location,
          index,
          stream,
          name: currentStream ? entry.name + "-" + currentStream.name : entry.name,
        },
      });
      if (value) {
        setHash(value);
        setSaved({ tone: "success", text: "Copy saved" });
      }
    } catch (e) {
      setSaved({ tone: "error", text: String(e) });
    } finally {
      setSaving(false);
    }
  }
  const renderable =
    entry && data && total <= 2097152 && ((/^iVBOR|^\/9j\/|^Qk/.test(data.data) && !offset) || !!picture);
  const next = data && data.offset + data.window < data.size;
  const target = Number(jump);
  const valid = /^(0x[0-9a-f]+|\d+)$/i.test(jump.trim()) && Number.isSafeInteger(target) && target < total;
  return (
    <div id="ix-preview" className="ix-preview">
      <div className="ix-bar ix-preview-title">
        <strong title={entry?.name}>{entry ? entry.name : volume.folder + " · Raw volume"}</strong>
        {entry && (
          <button
            title={marked ? "Remove bookmark" : "Bookmark file"}
            aria-label={marked ? "Remove bookmark" : "Bookmark file"}
            aria-pressed={marked}
            onClick={mark}
          >
            <Bookmark size={15} fill={marked ? "currentColor" : "none"} />
          </button>
        )}
        {entry && data && (
          <button
            disabled={saving || hashing}
            aria-label="Save a copy"
            title="Save a copy"
            onClick={() => void exportFile()}
          >
            {saving ? <LoaderCircle className="scan-spinner" size={15} /> : <Download size={15} />}
          </button>
        )}
        {entry && data && !hash && (
          <button className="ix-action" disabled={hashing} onClick={() => void digest()}>
            {hashing ? <LoaderCircle size={14} className="scan-spinner" /> : <Hash size={14} />}
            {hashing ? "Hashing file…" : "Calculate SHA-256"}
          </button>
        )}
        {canRead && mode === "text" && !picture && (
          <select aria-label="Text encoding" value={encoding} onChange={(e) => setEncoding(e.target.value)}>
            <option value="utf-8">UTF-8</option>
            <option value="utf-16le">UTF-16 LE</option>
            <option value="utf-16be">UTF-16 BE</option>
            <option value="windows-1252">Western</option>
            <option value="windows-1256">Arabic</option>
          </select>
        )}
        {canRead && (
          <div className="ix-segment">
            {renderable && (
              <button
                aria-pressed={!!picture}
                onClick={() => {
                  setSaved(undefined);
                  request<string>(session, { action: "picture", ...location, index, stream })
                    .then(setPicture)
                    .catch((e) => setSaved({ tone: "error", text: String(e) }));
                }}
              >
                Image
              </button>
            )}
            <button
              aria-pressed={!picture && mode === "text"}
              onClick={() => {
                setPicture("");
                setMode("text");
              }}
            >
              Text
            </button>
            <button
              aria-pressed={!picture && mode === "hex"}
              onClick={() => {
                setPicture("");
                setMode("hex");
              }}
            >
              Hex
            </button>
          </div>
        )}
        <button aria-label="Close preview" title="Close preview" onClick={dismiss}>
          <X size={15} />
        </button>
      </div>
      <div className="ix-preview-body">
        <div className="ix-properties">
          {entry ? (
            <>
              {!!entry.streams?.length && (
                <div className="ix-streams" role="group" aria-label="Data streams">
                  {entry.kind === "file" && (
                    <button aria-pressed={stream === undefined} onClick={() => onStream()}>
                      Main file
                    </button>
                  )}
                  {entry.streams.map((item) => (
                    <button
                      key={item.id}
                      title={item.name}
                      aria-pressed={item.id === stream}
                      onClick={() => onStream(item.id)}
                    >
                      {item.name}
                    </button>
                  ))}
                </div>
              )}
              {saved && (
                <Feedback compact tone={saved.tone}>
                  {saved.text}
                </Feedback>
              )}
              {entry.deleted && (
                <p className="ix-deleted">{data ? "Deleted entry · recovery candidate" : "Deleted entry"}</p>
              )}
              <dl>
                <dt>Record</dt>
                <dd>{entry.record}</dd>
                <dt>Size</dt>
                <dd>{entry.size === null && !currentStream ? "—" : num(total) + " bytes"}</dd>
                <dt>Modified</dt>
                <dd>{stamp(entry.modified)}</dd>
                <dt>Created</dt>
                <dd>{stamp(entry.created)}</dd>
                <dt>Accessed</dt>
                <dd>{stamp(entry.accessed)}</dd>
              </dl>
              {hash && (
                <div className="ix-digest">
                  <button
                    onClick={() =>
                      void navigator.clipboard
                        .writeText(hash)
                        .then(() => {
                          setCopied(true);
                          setSaved(undefined);
                        })
                        .catch(() =>
                          setSaved({ tone: "warning", text: "Select the hash to copy it manually." }),
                        )
                    }
                  >
                    {copied ? <Check size={13} /> : <Copy size={13} />} {copied ? "Copied" : "Copy SHA-256"}
                  </button>
                  <code>{hash}</code>
                </div>
              )}
            </>
          ) : (
            <dl>
              <dt>Filesystem</dt>
              <dd>{volume.filesystem}</dd>
              <dt>Size</dt>
              <dd>{num(volume.size)} bytes</dd>
              <dt>Disk start</dt>
              <dd>{num(volume.offset)}</dd>
              <dt>Disk offset</dt>
              <dd>{num(volume.offset + offset)}</dd>
            </dl>
          )}
        </div>
        <div className="ix-bytes">
          <div className="ix-view" key={offset + String(mode)}>
            {picture ? (
              <img
                className="ix-image"
                src={picture}
                alt={entry?.name}
                onError={() => {
                  setPicture("");
                  setSaved({ tone: "error", text: "Image could not be displayed." });
                }}
              />
            ) : error ? (
              <Feedback tone="error">{error}</Feedback>
            ) : !canRead ? (
              <p className="ix-note">
                {entry?.kind === "link"
                  ? "Links are shown without following them."
                  : "Only the directory record is available."}
              </p>
            ) : data ? (
              <DataView mode={mode ?? "hex"} chunk={data} encoding={encoding} />
            ) : (
              <Feedback compact tone="progress">
                Reading file…
              </Feedback>
            )}
          </div>
          {!picture && canRead && total > 0 && (
            <div className="ix-bar ix-offset">
              <span>
                {data ? num(offset) + "–" + num(Math.min(offset + data.window, total) - 1) : num(offset)} /{" "}
                {num(total)} bytes
              </span>
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  if (valid && !hashing) {
                    setOffset(target);
                    setJump("");
                  }
                }}
              >
                <input
                  aria-label="Byte offset"
                  title="Decimal or hexadecimal byte offset"
                  placeholder="Byte offset"
                  value={jump}
                  onChange={(e) => setJump(e.target.value)}
                />
                <button disabled={!valid || hashing}>Go</button>
              </form>
              <button
                aria-label="Previous bytes"
                disabled={!offset || !data || hashing}
                onClick={() => data && setOffset(Math.max(0, offset - data.window))}
              >
                <ChevronLeft size={15} />
              </button>
              <button
                aria-label="Next bytes"
                disabled={!next || hashing}
                onClick={() => data && setOffset(offset + data.window)}
              >
                <ChevronRight size={15} />
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

const previewKey = "vamphunt.imagePreviewHeight";
const defaultHeight = 46;

function PreviewDivider() {
  const grip = useRef<HTMLDivElement>(null);
  const drag = useRef<{ pointer: number; y: number; height: number }>();
  useLayoutEffect(() => {
    const el = grip.current!;
    const panel = el.parentElement!;
    let preferred = defaultHeight;
    try {
      const saved = Number(localStorage.getItem(previewKey));
      if (saved > 0 && saved < 100) preferred = saved;
    } catch {
      /* Storage can be disabled. */
    }
    function layout() {
      const height = panel.clientHeight - el.offsetHeight;
      if (height < 1) return;
      const min = Math.min(160, height / 2);
      const max = Math.max(min, height - 146);
      const px = Math.round(Math.max(min, Math.min(max, (height * preferred) / 100)));
      panel.style.setProperty("--ix-preview-height", px + "px");
      el.setAttribute("aria-valuemin", String(Math.round(min)));
      el.setAttribute("aria-valuemax", String(Math.round(max)));
      el.setAttribute("aria-valuenow", String(px));
      el.setAttribute("aria-valuetext", px + " pixels");
    }
    function adjust(px?: number) {
      const available = panel.clientHeight - el.offsetHeight;
      if (available <= 0) return;
      preferred = px === undefined ? defaultHeight : Math.min(100, Math.max(0, (px * 100) / available));
      layout();
      if (px !== undefined) preferred = (height() * 100) / available;
    }
    const height = () => Number(el.getAttribute("aria-valuenow"));
    function save() {
      try {
        localStorage.setItem(previewKey, String(preferred));
      } catch {
        /* Session only. */
      }
    }
    const observer = new ResizeObserver(layout);
    observer.observe(panel);
    layout();
    el.onpointerdown = (e) => {
      if (e.button !== 0 || !e.isPrimary || drag.current) return;
      el.setPointerCapture(e.pointerId);
      drag.current = { pointer: e.pointerId, y: e.clientY, height: height() };
      panel.classList.add("ix-dragging");
    };
    el.onpointermove = (e) => {
      const start = drag.current;
      if (start?.pointer === e.pointerId) adjust(start.height + start.y - e.clientY);
    };
    el.onlostpointercapture = () => {
      drag.current = undefined;
      panel.classList.remove("ix-dragging");
      save();
    };
    el.ondblclick = () => {
      adjust();
      save();
    };
    el.onkeydown = (e) => {
      const step = e.shiftKey ? 64 : 16;
      switch (e.key) {
        case "ArrowUp":
          adjust(height() + step);
          break;
        case "ArrowDown":
          adjust(height() - step);
          break;
        case "Home":
          adjust(0);
          break;
        case "End":
          adjust(panel.clientHeight);
          break;
        case "Enter":
          adjust();
          break;
        default:
          return;
      }
      e.preventDefault();
      save();
    };
    return () => {
      observer.disconnect();
      panel.classList.remove("ix-dragging");
      el.onpointerdown = el.onpointermove = el.onlostpointercapture = el.ondblclick = el.onkeydown = null;
      drag.current = undefined;
    };
  }, []);
  return (
    <div
      ref={grip}
      className="ix-divider"
      role="separator"
      aria-label="Preview height"
      aria-controls="ix-preview"
      aria-orientation="horizontal"
      tabIndex={0}
      title="Drag or use ↑ ↓ to resize the preview. Double-click or press Enter to reset."
    />
  );
}

type Hit = {
  volume: number;
  trail: number[];
  folders: string[];
  name: string;
  index: number;
  deleted: boolean;
  record?: string;
  size?: number | null;
  modified?: string;
};
function ImageTools({
  session,
  disk,
  marks,
  openHit,
  remove,
}: {
  session: string;
  disk: Disk;
  marks: Hit[];
  openHit: (h: Hit) => Promise<void>;
  remove: (h: Hit) => void;
}) {
  const [tab, setTab] = useState<"search" | "marks">();
  const [text, setText] = useState("");
  const [results, setResults] = useState<Hit[]>([]);
  const [status, setStatus] = useState<Notice>();
  const [busy, setBusy] = useState(false);
  const serial = useRef(0);
  useEffect(
    () => () => {
      serial.current++;
    },
    [],
  );
  function stop() {
    serial.current++;
    setBusy(false);
    if (busy) setStatus({ tone: "warning", text: "Search stopped." });
  }
  async function search() {
    if (!text.trim()) return;
    const n = ++serial.current;
    setBusy(true);
    setResults([]);
    setStatus({ tone: "progress", text: "Searching…" });
    let total = 0;
    try {
      for (let reset = true; serial.current === n; reset = false) {
        const page = await request<{
          checked: number;
          hits: Hit[];
          skipped: number;
          done: boolean;
          limited: boolean;
        }>(session, { action: "search", reset, query: text });
        if (n !== serial.current) return;
        total += page.hits.length;
        setResults((h) => [...h, ...page.hits]);
        setStatus({
          tone: !page.done
            ? "progress"
            : page.skipped || page.limited
              ? "warning"
              : total
                ? "success"
                : "info",
          text:
            (page.limited ? "First 250 results" : num(total) + " found") +
            " · " +
            num(page.checked) +
            " entries checked" +
            (page.skipped ? " · " + num(page.skipped) + " folders skipped" : ""),
        });
        if (page.done) break;
      }
    } catch (e) {
      if (n === serial.current) setStatus({ tone: "error", text: String(e) });
    } finally {
      if (n === serial.current) setBusy(false);
    }
  }
  return (
    <div className="ix-tools">
      <button
        title="Search names in all readable volumes"
        aria-label="Search disk"
        aria-pressed={tab === "search"}
        onClick={() => {
          stop();
          setTab(tab === "search" ? undefined : "search");
        }}
      >
        <Search size={15} />
        Search disk
      </button>
      <button
        title="Bookmarks for this disk"
        aria-label="Bookmarks"
        aria-pressed={tab === "marks"}
        onClick={() => {
          stop();
          setTab(tab === "marks" ? undefined : "marks");
        }}
      >
        <Bookmark size={15} />
        {marks.length || null}
      </button>
      {tab && (
        <div
          className="ix-popup"
          role="dialog"
          aria-label={tab === "marks" ? "Saved bookmarks" : "Search disk"}
          onKeyDown={(e) => {
            if (e.key === "Escape") {
              stop();
              setTab(undefined);
            }
          }}
        >
          <div className="ix-bar">
            <strong>{tab === "marks" ? "Bookmarks" : "Search all volumes"}</strong>
            <button
              aria-label="Close panel"
              onClick={() => {
                stop();
                setTab(undefined);
              }}
            >
              <X size={15} />
            </button>
          </div>
          {tab === "search" ? (
            <>
              <form
                className="ix-bar"
                onSubmit={(e) => {
                  e.preventDefault();
                  if (busy) {
                    stop();
                  } else void search();
                }}
              >
                <input
                  autoFocus
                  placeholder="File or folder name"
                  aria-label="File or folder name"
                  value={text}
                  onChange={(e) => {
                    stop();
                    setText(e.target.value);
                    setResults([]);
                    setStatus(undefined);
                  }}
                />
                <button disabled={!text.trim()} className="ix-action">
                  {busy ? "Stop" : "Find"}
                </button>
              </form>
              {status && (
                <Feedback compact tone={status.tone}>
                  {status.text}
                </Feedback>
              )}
            </>
          ) : !marks.length ? (
            <p>Open a file and click the bookmark icon to save its location on this device.</p>
          ) : null}
          <div className="ix-hits">
            {(tab === "marks" ? marks : results).map((h, i) => (
              <div className="ix-bar" key={i}>
                <button
                  className="ix-hit"
                  onClick={() => {
                    stop();
                    setTab(undefined);
                    void openHit(h);
                  }}
                >
                  <bdi>
                    {h.name}
                    {h.deleted ? " (deleted)" : ""}
                  </bdi>
                  <small>
                    {[disk.volumes[h.volume]?.label || disk.volumes[h.volume]?.folder, ...h.folders].join(
                      " / ",
                    )}
                  </small>
                </button>
                {tab === "marks" && (
                  <button aria-label={"Remove bookmark " + h.name} onClick={() => remove(h)}>
                    <X size={14} />
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

type Place = {
  id: number;
  folders: Entry[];
  query: string;
  page: number;
  deleted: boolean;
  selected?: Entry | null;
};
function Files({
  openLab,
  labBusy,
  disk,
  session,
  formatSize,
  source,
  caseKey,
}: {
  openLab: (target: FolderTarget) => void;
  labBusy: boolean;
  disk: Disk;
  session: string;
  formatSize: Size;
  source: string;
  caseKey: string;
}) {
  const key =
    "vamphunt.fileBookmarks." +
    JSON.stringify([caseKey, source, disk.size, disk.volumes.map((v) => [v.offset, v.size, v.label])]);
  const [marks, setMarks] = useState<Hit[]>(() => {
    try {
      const saved = JSON.parse(localStorage.getItem(key) || "[]");
      return Array.isArray(saved)
        ? saved.filter((h) => h && Array.isArray(h.folders) && Array.isArray(h.trail))
        : [];
    } catch {
      return [];
    }
  });
  const [notice, setNotice] = useState("");
  function saveMarks(value: Hit[]) {
    try {
      localStorage.setItem(key, JSON.stringify(value));
      setMarks(value);
      setNotice("");
    } catch {
      setNotice("Could not save bookmarks on this device.");
    }
  }
  const locationKey = "vamphunt:image-location:" + caseKey;
  const [initial] = useState<Place>(() => {
    try {
      const saved = JSON.parse(localStorage.getItem(locationKey) || "null");
      const place = saved?.place as Place;
      if (
        disk.selection &&
        saved?.selection === disk.selection &&
        saved?.source === source &&
        disk.volumes[place.id] &&
        Array.isArray(place.folders)
      )
        return place;
    } catch {}
    return {
      id: Math.max(
        0,
        disk.volumes.findIndex((v) => !v.issue),
      ),
      folders: [],
      page: 0,
      query: "",
      deleted: false,
    };
  });
  const [id, setId] = useState(initial.id);
  const volume = disk.volumes[id];
  const [folders, setFolders] = useState(initial.folders);
  const [page, setPage] = useState(initial.page);
  const [query, setQuery] = useState(initial.query);
  const [deleted, setDeleted] = useState(initial.deleted);
  const [list, setList] = useState<Listing>();
  const [error, setError] = useState("");
  const [selected, setSelected] = useState<Entry | null | undefined>(
    volume?.issue || initial.selected === null ? null : undefined,
  );
  const pending = useRef(initial.selected);
  const back = useRef<Place[]>([]),
    forward = useRef<Place[]>([]);
  const [menu, setMenu] = useState<{ x: number; y: number; entry?: Entry }>();
  const place = (): Place => ({ id, folders, page, query, deleted, selected });
  useEffect(() => {
    if (!list && !volume?.issue) return;
    try {
      localStorage.setItem(
        locationKey,
        JSON.stringify({ selection: disk.selection, source, place: place() }),
      );
    } catch {}
  }, [list, selected, volume, locationKey, disk.selection, source]);
  useEffect(() => {
    if (!menu) return;
    const close = () => setMenu(undefined);
    const outside = (e: PointerEvent) => {
      if (!(e.target as HTMLElement).closest(".image-menu")) close();
    };
    window.addEventListener("pointerdown", outside);
    window.addEventListener("keydown", close);
    window.addEventListener("resize", close);
    return () => {
      window.removeEventListener("pointerdown", outside);
      window.removeEventListener("keydown", close);
      window.removeEventListener("resize", close);
    };
  }, [menu]);
  function context(e: React.MouseEvent, entry?: Entry) {
    e.preventDefault();
    setMenu({
      entry,
      x: Math.min(e.clientX, window.innerWidth - 238),
      y: Math.min(e.clientY, window.innerHeight - 97),
    });
  }
  function travel(previous: Place[], next: Place[]) {
    const p = previous.pop();
    if (!p) return;
    next.push(place());
    reset();
    pending.current = p.selected;
    setId(p.id);
    setFolders(p.folders);
    setQuery(p.query);
    setPage(p.page);
    setDeleted(p.deleted);
    if (p.selected === null) setSelected(null);
  }
  const table = useRef<HTMLDivElement>(null);
  const trail = folders.map((f) => f.index);
  useEffect(() => {
    if (!volume || volume.issue) return;
    let current = true;
    const timeout = window.setTimeout(
      () => {
        request<Listing>(session, { action: "list", volume: id, trail, query, deleted_only: deleted, page })
          .then((value) => {
            if (current) {
              const wanted = pending.current;
              if (wanted) {
                setSelected(
                  value.rows.find(
                    (f) => f.index === wanted.index && f.record === wanted.record && f.name === wanted.name,
                  ),
                );
                pending.current = undefined;
              }
              setList(value);
              if (table.current) table.current.scrollTop = 0;
            }
          })
          .catch((e) => {
            if (current) setError(String(e));
          });
      },
      query ? 160 : 0,
    );
    return () => {
      current = false;
      window.clearTimeout(timeout);
    };
  }, [session, id, folders, query, deleted, page, volume]);
  function reset() {
    pending.current = undefined;
    setSelected(undefined);
    setList(undefined);
    setError("");
  }
  function navigate(to: Entry[], next = id) {
    back.current = [...back.current.slice(-49), place()];
    forward.current = [];
    reset();
    setQuery("");
    setPage(0);
    setDeleted(false);
    setId(next);
    setFolders(to);
    if (disk.volumes[next].issue) setSelected(null);
  }
  async function openHit(hit: Hit) {
    setNotice("");
    try {
      const value = await request<{ entry: Entry; parents: Entry[]; page: number }>(session, {
        action: "locate",
        ...hit,
      });
      const file = value.entry;
      if (
        hit.record &&
        (file.record !== hit.record || file.size !== hit.size || file.modified !== hit.modified)
      )
        throw Error("File details changed. Check the source disk.");
      if (file.kind === "folder") navigate([...value.parents, file], hit.volume);
      else {
        navigate(value.parents, hit.volume);
        setPage(value.page);
        setSelected(file);
      }
    } catch (e) {
      setNotice(String(e));
    }
  }
  const mark = marks.find(
    (m) =>
      m.volume === id &&
      m.index === selected?.index &&
      m.name === selected?.name &&
      m.trail.join(".") === trail.join("."),
  );
  useLayoutEffect(() => {
    if (selected && list)
      table.current?.querySelector(".ix-row[aria-pressed=true]")?.scrollIntoView({ block: "nearest" });
  }, [selected, list]);
  const toggleMark = () => {
    if (!selected) return;
    if (mark) saveMarks(marks.filter((m) => m !== mark));
    else
      saveMarks([
        ...marks,
        {
          volume: id,
          trail,
          folders: folders.map((f) => f.name),
          index: selected.index,
          name: selected.name,
          record: selected.record,
          size: selected.size,
          modified: selected.modified,
          deleted: selected.deleted,
        },
      ]);
  };
  const first = page * (list?.page_size ?? 0);
  const preview = selected !== undefined;
  if (!volume) return <Feedback tone="warning">No volumes were found.</Feedback>;
  return (
    <>
      <div className="ix-bar ix-source">
        <HardDrive size={17} />
        <strong title={source}>{leaf(source)}</strong>
        <span>{disk.format}</span>
        <span>{disk.layout}</span>
        <span>{formatSize(disk.size)}</span>
        <ImageTools
          session={session}
          disk={disk}
          marks={marks}
          openHit={openHit}
          remove={(h) => saveMarks(marks.filter((m) => m !== h))}
        />
      </div>
      {notice && (
        <Feedback tone="error" onDismiss={() => setNotice("")}>
          {notice}
        </Feedback>
      )}
      <div className={"ix-content" + (preview ? " has-preview" : "")}>
        <div className="ix-volumes">
          <div className="ix-label">
            <Layers size={14} />
            Volumes <span>{disk.volumes.length}</span>
          </div>
          {disk.volumes.map((v, i) => (
            <button className="ix-volume" key={i} aria-pressed={i === id} onClick={() => navigate([], i)}>
              <HardDrive size={16} />
              <span>
                <bdi title={v.folder}>{v.label || v.folder}</bdi>
                <small>
                  {v.filesystem} · {formatSize(v.size)}
                </small>
              </span>
            </button>
          ))}
          <div className="ix-volume-info">
            <span>Disk offset</span>
            <code>{num(volume.offset)}</code>
            <span>{volume.filesystem === "APFS" ? "Shared container size" : "Volume size"}</span>
            <code>{num(volume.size)} bytes</code>
            <button className="ix-action" aria-pressed={selected === null} onClick={() => setSelected(null)}>
              <Binary size={15} />
              Volume hex
            </button>
          </div>
        </div>
        <div className="ix-directory">
          {menu && (
            <div className="image-menu" style={{ left: menu.x, top: menu.y }}>
              <button
                onClick={() => {
                  const path = [
                    volume.folder,
                    ...folders.map((f) => f.name),
                    ...(menu.entry ? [menu.entry.name] : []),
                  ].join("/");
                  void navigator.clipboard.writeText(path).catch(() => setNotice("Could not copy the path."));
                  setMenu(undefined);
                }}
              >
                Copy full image path
              </button>
              <button
                disabled={
                  labBusy ||
                  folders.some((f) => f.deleted) ||
                  !!(menu.entry?.kind === "folder" && menu.entry.deleted) ||
                  !!volume.issue
                }
                onClick={() => {
                  const parts = folders.map((f) => f.name);
                  if (menu.entry?.kind === "folder") parts.push(menu.entry.name);
                  setMenu(undefined);
                  openLab({
                    source,
                    selection: disk.selection,
                    volume: id,
                    folder: volume.folder,
                    parts,
                    token: crypto.randomUUID(),
                  });
                }}
              >
                Open folder in Script Lab
              </button>
            </div>
          )}
          <div className="ix-bar ix-toolbar">
            <button
              title="Back"
              aria-label="Back"
              disabled={!back.current.length}
              onClick={() => travel(back.current, forward.current)}
            >
              <ChevronLeft size={16} />
            </button>
            <button
              title="Forward"
              aria-label="Forward"
              disabled={!forward.current.length}
              onClick={() => travel(forward.current, back.current)}
            >
              <ChevronRight size={16} />
            </button>
            <button
              disabled={!folders.length}
              title="Up one folder"
              aria-label="Up one folder"
              onClick={() => navigate(folders.slice(0, -1))}
            >
              <ArrowUp size={16} />
            </button>
            <div
              className="ix-path"
              onContextMenu={(e) => context(e)}
              ref={(el) => {
                if (el) el.scrollLeft = el.scrollWidth;
              }}
            >
              <button onClick={() => navigate([])}>{volume.folder}</button>
              {folders.map((f, i) => (
                <span key={i}>
                  <ChevronRight size={12} />
                  <button onClick={() => navigate(folders.slice(0, i + 1))}>{f.name}</button>
                </span>
              ))}
            </div>
            <div className="ix-search">
              <Search size={14} />
              <input
                placeholder="Filter this folder"
                aria-label="Filter this folder"
                value={query}
                disabled={!!volume.issue}
                maxLength={240}
                onChange={(e) => {
                  reset();
                  setQuery(e.target.value);
                  setPage(0);
                }}
              />
              {query && (
                <button
                  aria-label="Clear filter"
                  onClick={() => {
                    reset();
                    setQuery("");
                    setPage(0);
                  }}
                >
                  <X size={13} />
                </button>
              )}
            </div>
            <button
              className="ix-filter"
              disabled={!!volume.issue || volume.filesystem === "APFS"}
              aria-pressed={deleted}
              title={
                volume.filesystem === "APFS"
                  ? "The APFS directory lists live entries only."
                  : "Show deleted entries only"
              }
              onClick={() => {
                reset();
                setDeleted(!deleted);
                setPage(0);
              }}
            >
              <Trash2 size={14} />
              Deleted
            </button>
          </div>
          <div ref={table} className="ix-table">
            <div className="ix-row ix-columns">
              <span>Name</span>
              <span>Size</span>
              <span>Modified</span>
            </div>
            {volume.issue ? (
              <Feedback tone="warning">{volume.issue} Use Volume hex to inspect the bytes.</Feedback>
            ) : error ? (
              <Feedback tone="error">{error}</Feedback>
            ) : !list ? (
              <Feedback compact tone="progress">
                Reading folder…
              </Feedback>
            ) : !list.rows.length ? (
              <div className="ix-note">
                {query || deleted ? "No matching entries in this folder." : "This folder is empty."}
              </div>
            ) : (
              list.rows.map((f) => {
                const Icon = f.deleted
                  ? Trash2
                  : f.kind === "folder"
                    ? Folder
                    : f.kind === "link"
                      ? Link2
                      : f.kind === "file"
                        ? FileText
                        : File;
                return (
                  <button
                    key={f.index}
                    onContextMenu={(e) => context(e, f)}
                    className={"ix-row" + (f.deleted ? " ix-deleted" : "")}
                    aria-pressed={selected?.index === f.index}
                    aria-label={(f.kind === "folder" ? "Open folder " : "Inspect ") + f.name}
                    onClick={() => (f.kind === "folder" ? navigate([...folders, f]) : setSelected(f))}
                  >
                    <span title={f.name}>
                      <Icon size={16} className={f.kind} />
                      <bdi>{f.name}</bdi>
                      {!!f.streams?.length && (
                        <small className="ix-stream-label">
                          {f.streams.length} {f.streams.length === 1 ? "stream" : "streams"}
                        </small>
                      )}
                      {f.deleted && <small>Deleted</small>}
                      {f.kind === "folder" && <ChevronRight size={13} />}
                    </span>
                    <span title={f.size !== null ? num(f.size) + " bytes" : undefined}>
                      {f.size === null ? "—" : formatSize(f.size)}
                    </span>
                    <span>{stamp(f.modified)}</span>
                  </button>
                );
              })
            )}
          </div>
          <div className="ix-bar ix-count">
            <span>
              {list &&
                list.count > list.page_size &&
                num(first + 1) + "–" + num(first + list.rows.length) + " of "}
              {list && num(list.count) + " " + (list.count === 1 ? "entry" : "entries")}
            </span>
            {list && list.count > list.page_size && (
              <>
                <button
                  disabled={!page}
                  aria-label="Previous entries"
                  onClick={() => {
                    reset();
                    setPage(page - 1);
                  }}
                >
                  <ChevronLeft size={14} />
                </button>
                <button
                  disabled={first + list.page_size >= list.count}
                  aria-label="Next entries"
                  onClick={() => {
                    reset();
                    setPage(page + 1);
                  }}
                >
                  <ChevronRight size={14} />
                </button>
              </>
            )}
          </div>
        </div>
        {preview && <PreviewDivider />}
        {selected !== undefined && (
          <PreviewBox
            marked={!!mark}
            mark={toggleMark}
            key={id + "/" + trail.join("/") + "/" + (selected?.index ?? "hex")}
            entry={selected}
            session={session}
            location={{ volume: id, trail }}
            volume={volume}
            dismiss={() => setSelected(undefined)}
          />
        )}
      </div>
    </>
  );
}

export function ImageExplorer({
  openLab,
  labBusy,
  caseKey = "",
  initialSource,
  formatSize,
  onSource,
}: {
  openLab: (target: FolderTarget) => void;
  labBusy: boolean;
  initialSource: string;
  caseKey?: string;
  formatSize: Size;
  onSource: (path: string) => void;
}) {
  const [path, setPath] = useState(initialSource);
  const [source, setSource] = useState(initialSource);
  const [session, setSession] = useState("");
  const [disk, setDisk] = useState<Disk>();
  const [error, setError] = useState("");
  useEffect(() => {
    if (!source) return;
    const id = crypto.randomUUID();
    let active = true;
    const start = window.setTimeout(() => {
      setSession(id);
      request<Disk>(id, { action: "open", source })
        .then((value) => {
          if (active) setDisk(value);
        })
        .catch((e) => {
          if (active) {
            setError(String(e));
            setSource("");
          }
        });
    }, 0);
    return () => {
      active = false;
      window.clearTimeout(start);
      close(id);
    };
  }, [source]);
  function open(value: string) {
    if (source && source === value.trim()) return;
    setDisk(undefined);
    setPath(value);
    setError("");
    setSource(value.trim());
    onSource(value.trim());
  }
  async function browse() {
    try {
      const selected = await pickPath({
        title: "Open disk image read-only",
        initial: path,
        extensions: imageExtensions,
      });
      if (typeof selected === "string") open(selected);
    } catch (e) {
      setError(String(e));
    }
  }
  return (
    <section className="ix" aria-label="Image explorer">
      <div className="ix-bar ix-top">
        <h2>Image explorer</h2>
        <span className="ix-lock">
          <LockKeyhole size={13} />
          Read-only
        </span>
        {source && (
          <>
            <button className="ix-action" onClick={() => void browse()}>
              <FolderOpen size={15} />
              Change image
            </button>
            <button
              title="Close image and release source files"
              aria-label="Close image"
              onClick={() => {
                setSource("");
                setDisk(undefined);
                setError("");
                onSource("");
              }}
            >
              <X size={17} />
            </button>
          </>
        )}
      </div>
      {!source && (
        <div className="ix-start">
          <h3>Open a disk image</h3>
          <p>
            Browse folders, inspect deleted entries and preview file contents without importing the image.
          </p>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              open(path);
            }}
          >
            <input
              aria-label="Image path"
              placeholder="Paste a disk image path"
              value={path}
              aria-invalid={!!error}
              onChange={(e) => {
                setPath(e.target.value);
                setError("");
              }}
            />
            <button className="ix-action" type="button" onClick={() => void browse()}>
              <FolderOpen size={15} />
              Browse
            </button>
            <button className="ix-primary" disabled={!path.trim()}>
              Open image
            </button>
          </form>
          {error && (
            <Feedback tone="error" onDismiss={() => setError("")}>
              {error}
            </Feedback>
          )}
          <div className="ix-formats">
            <strong>Supported images</strong>
            <dl>
              <div>
                <dt>VMware</dt>
                <dd>VMDK</dd>
              </div>
              <div>
                <dt>Hyper-V</dt>
                <dd>VHD, VHDX, AVHD, AVHDX</dd>
              </div>
              <div>
                <dt>EnCase</dt>
                <dd>E01, Ex01</dd>
              </div>
              <div>
                <dt>Raw disk</dt>
                <dd>DD, IMG, RAW</dd>
              </div>
            </dl>
          </div>
          <Feedback compact tone="info">
            {imageHint(path) ||
              "For E01 and Ex01 images, open the first segment. Keep all parts in the same folder."}
          </Feedback>
        </div>
      )}
      {source && error && (
        <Feedback tone="error" onDismiss={() => setError("")}>
          {error}
        </Feedback>
      )}
      {source && !disk && <Feedback tone="progress">Opening {leaf(source)}…</Feedback>}
      {disk && (
        <div className="ix-panel">
          <Files
            openLab={openLab}
            labBusy={labBusy}
            key={session}
            source={source}
            caseKey={caseKey}
            disk={disk}
            session={session}
            formatSize={formatSize}
          />
        </div>
      )}
      {disk && (
        <div className="ix-foot" title={source}>
          <span>{source}</span>
          <span>Preview only · Full verification runs on import</span>
        </div>
      )}
    </section>
  );
}

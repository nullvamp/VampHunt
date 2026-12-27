import { memo, useEffect, useLayoutEffect, useMemo, useRef, useState, type UIEvent } from "react";
import { createPortal } from "react-dom";
import { ArrowDown, ArrowUp, Copy, Filter, FilterX, Check, Eye, Plus } from "lucide-react";
import { eventLabel } from "./recordFields";
import { utcTime } from "./utc";
import { utcParts } from "./utc";

export type TimelineEvent = {
  id: number;
  timestamp_utc: string | null;
  artifact_type: string;
  event_type: string;
  host: string | null;
  user: string | null;
  path: string | null;
  process: string | null;
  summary: string;
  source_database: string;
  source_table: string;
  source_row_id: string;
};

export const columnLabels: Record<string, string> = {
  time: "Time UTC",
  type: "Type",
  host: "Host",
  user: "User",
  process: "Process",
  path: "Path",
  summary: "Event",
  source: "Source",
};
const fields: Record<string, keyof TimelineEvent> = {
  time: "timestamp_utc",
  type: "event_type",
  host: "host",
  user: "user",
  process: "process",
  path: "path",
  summary: "summary",
  source: "source_table",
};
const kinds: Record<string, string> = { type: "kind", host: "entity", user: "entity" };
export type CellFilter = { column: string; value: string; exclude: boolean };
type Props = {
  sort: string;
  ascending: boolean;
  search: string;
  onSort: (column: string) => void;
  reorder: (columns: string[]) => void;
  filter: (item: CellFilter) => void;
  position: React.MutableRefObject<{ row: number; left: number; atEnd: boolean }>;
  onError: (e: string) => void;

  events: TimelineEvent[];
  selectedEvents: number[];
  visibleColumns: string[];
  eventDensity: "compact" | "comfortable";
  textSize: number;
  toggleEvent: (id: number) => void;
  inspectEvent: (id: number) => void;
};

function highlight(text: string, term: string) {
  if (!term || term.length > 1024 || !text.toLowerCase().includes(term.toLowerCase())) return text;
  const pattern = new RegExp("(" + term.replace(/[.*+?^{}$()|[\]\\]/g, "\\$&") + ")", "gi");
  return text.split(pattern).map((part, i) => (i % 2 ? <mark key={i}>{part}</mark> : part));
}
function renderValue(event: TimelineEvent, column: string, value: string, term: string) {
  if (column === "time") {
    const time = utcTime(value);
    if (time)
      return (
        <>
          <span>{highlight(time.label.slice(0, 11), term)}</span>
          <span>{highlight(time.label.slice(11), term)}</span>
        </>
      );
  }
  if (column === "type") return highlight(eventLabel(value), term);
  if (column === "source")
    return (
      <>
        <span>{highlight(value, term)}</span>
        <small>{highlight(event.source_row_id, term)}</small>
      </>
    );
  if (column === "summary") {
    const parts = utcParts(value);
    if (parts)
      return parts.map((part, index) =>
        typeof part === "string" ? (
          highlight(part, term)
        ) : (
          <time key={index} title={part.full}>
            {highlight(part.label, term)}
          </time>
        ),
      );
  }
  return highlight(value, term);
}
function loadWidths(): Record<string, number> {
  try {
    const raw = JSON.parse(localStorage.getItem("vamphunt:explorer-widths") ?? "{}");
    return Object.fromEntries(
      Object.keys(fields)
        .filter((k) => Number.isFinite(raw[k]) && raw[k] >= 84 && raw[k] <= 1200)
        .map((k) => [k, raw[k]]),
    );
  } catch {
    return {};
  }
}

export const EventTable = memo(function EventTable({
  events,
  search,
  sort,
  ascending,
  onSort,
  reorder,
  filter,
  position,
  onError,
  selectedEvents,
  visibleColumns,
  eventDensity,
  textSize,
  toggleEvent,
  inspectEvent,
}: Props) {
  const table = useRef<HTMLDivElement>(null);
  const [firstRow, setFirstRow] = useState(0);
  const [height, setHeight] = useState(700);
  const selection = useMemo(() => new Set(selectedEvents), [selectedEvents]);
  // One measurement drives the visible rows and both virtual spacers.
  const rowHeight = 2 * textSize + (eventDensity === "compact" ? 14 : 26);
  // Remember the position before the browser clamps scrollTop on a smaller font.
  const [menu, setMenu] = useState<{ column: string; value: string; x: number; y: number }>();
  const popup = useRef<HTMLDivElement>(null);
  const drag = useRef("");
  const [widths, setWidths] = useState(loadWidths);
  useEffect(() => {
    const timer = window.setTimeout(() => {
      try {
        localStorage.setItem("vamphunt:explorer-widths", JSON.stringify(widths));
      } catch {}
    }, 150);
    return () => clearTimeout(timer);
  }, [widths]);
  function resize(col: string, width: number) {
    setWidths((old) => ({ ...old, [col]: Math.min(1200, Math.max(84, width)) }));
  }
  function move(from: string, to: string) {
    if (!visibleColumns.includes(from) || from === to) return;
    const cols = visibleColumns.filter((c) => c !== from);
    cols.splice(visibleColumns.indexOf(to), 0, from);
    reorder(cols);
  }
  useEffect(() => {
    if (!menu) return;
    const close = (e: Event) => {
      if (!popup.current?.contains(e.target as Node)) setMenu(undefined);
    };
    const esc = (e: KeyboardEvent) => {
      if (e.key === "Escape") setMenu(undefined);
    };
    window.addEventListener("pointerdown", close, true);
    window.addEventListener("keydown", esc);
    popup.current?.querySelector("button")?.focus();
    return () => {
      window.removeEventListener("pointerdown", close, true);
      window.removeEventListener("keydown", esc);
    };
  }, [menu]);
  const size = (column: string) => (widths[column] ? { flexBasis: widths[column] } : undefined);
  const overscan = 8;
  const start = Math.min(events.length, Math.max(0, firstRow - overscan));
  const end = Math.min(events.length, firstRow + Math.ceil(height / rowHeight) + overscan);

  useLayoutEffect(() => {
    const el = table.current!;
    const measure = () => setHeight(el.clientHeight);
    const observer = new ResizeObserver(measure);
    observer.observe(el);
    measure();
    return () => observer.disconnect();
  }, []);
  useLayoutEffect(() => {
    const el = table.current!;
    setMenu(undefined);
    if (!events.length) return;
    el.scrollLeft = position.current.left;
    el.scrollTop = position.current.atEnd ? el.scrollHeight : position.current.row * rowHeight;
    setFirstRow(Math.floor(el.scrollTop / rowHeight));
  }, [events, rowHeight, position]);
  function onScroll(event: UIEvent<HTMLDivElement>) {
    const el = event.currentTarget;
    const row = el.scrollTop / rowHeight;
    if (!events.length) return;
    if (menu) setMenu(undefined);
    position.current = {
      row,
      left: el.scrollLeft,
      atEnd: row > 0 && el.scrollHeight - el.clientHeight - el.scrollTop <= 2,
    };
    setFirstRow(Math.floor(row));
  }

  return (
    <div
      ref={table}
      className={`event-table event-table-${eventDensity}`}
      style={{ "--row-height": `${rowHeight}px` } as React.CSSProperties}
      onScroll={onScroll}
    >
      <div className="event-row event-head">
        <span className="row-actions">
          <strong>ACTIONS</strong>
        </span>
        {visibleColumns.map((column, index) => (
          <span
            key={column}
            style={size(column)}
            className={"col-head event-" + (kinds[column] ?? column)}
            onDragOver={(e) => {
              if (drag.current) e.preventDefault();
            }}
            onDrop={(e) => {
              e.preventDefault();
              move(drag.current, column);
              drag.current = "";
            }}
          >
            <button
              draggable
              onDragStart={(e) => {
                drag.current = column;
                e.dataTransfer.setData("text/plain", column);
                e.dataTransfer.effectAllowed = "move";
              }}
              onDragEnd={() => (drag.current = "")}
              onKeyDown={(e) => {
                if (e.altKey && ["ArrowLeft", "ArrowRight"].includes(e.key)) {
                  e.preventDefault();
                  const target = visibleColumns[index + (e.key === "ArrowLeft" ? -1 : 1)];
                  if (target) move(column, target);
                }
              }}
              onClick={() => onSort(column)}
              title="Sort · Drag to reorder or use Alt + Left / Right"
              aria-label={"Sort by " + columnLabels[column]}
            >
              <strong>{columnLabels[column].toUpperCase()}</strong>
              {sort === column && (ascending ? <ArrowUp size={13} /> : <ArrowDown size={13} />)}
            </button>
            <i
              className="col-resize"
              role="separator"
              aria-orientation="vertical"
              aria-label={"Resize " + columnLabels[column]}
              tabIndex={0}
              title="Drag to resize · Double-click to reset"
              onDoubleClick={() =>
                setWidths((old) => {
                  const next = { ...old };
                  delete next[column];
                  return next;
                })
              }
              onKeyDown={(e) => {
                if (!["ArrowLeft", "ArrowRight"].includes(e.key)) return;
                e.preventDefault();
                resize(
                  column,
                  e.currentTarget.parentElement!.offsetWidth + (e.key === "ArrowLeft" ? -16 : 16),
                );
              }}
              onPointerDown={(e) => {
                const el = e.currentTarget;
                el.setPointerCapture(e.pointerId);
                el.dataset.start = String(el.parentElement!.offsetWidth - e.clientX);
              }}
              onPointerMove={(e) => {
                const el = e.currentTarget;
                if (el.hasPointerCapture(e.pointerId)) resize(column, Number(el.dataset.start) + e.clientX);
              }}
            />
          </span>
        ))}
      </div>
      <div aria-hidden="true" style={{ height: start * rowHeight }} />
      {events.slice(start, end).map((event) => (
        <div className={`event-row ${selection.has(event.id) ? "selected" : ""}`} key={event.id}>
          <span className="row-actions">
            <button
              className={selection.has(event.id) ? "select-row active" : "select-row"}
              title="Add event to finding selection"
              aria-label="Select event for finding"
              aria-pressed={selection.has(event.id)}
              onClick={() => toggleEvent(event.id)}
            >
              {selection.has(event.id) ? <Check size={15} /> : <Plus size={15} />}
            </button>
            <button
              className="inspect-row"
              title="Inspect original parser record"
              onClick={() => inspectEvent(event.id)}
            >
              <Eye size={14} />
              View
            </button>
          </span>
          {visibleColumns.map((column) => {
            const raw = event[fields[column]];
            const value = raw == null ? "—" : String(raw);
            return (
              <span
                key={column}
                className={"event-" + (kinds[column] ?? column)}
                style={size(column)}
                title={
                  column === "time"
                    ? (utcTime(value)?.full ?? value)
                    : column === "source"
                      ? value + "\n" + event.source_row_id
                      : value
                }
                onContextMenu={(e) => {
                  if (raw == null || window.getSelection()?.toString()) return;
                  e.preventDefault();
                  setMenu({
                    column,
                    value,
                    x: Math.min(e.clientX, window.innerWidth - 238),
                    y: Math.min(e.clientY, window.innerHeight - 174),
                  });
                }}
              >
                {renderValue(event, column, value, search.trim())}
              </span>
            );
          })}
        </div>
      ))}
      <div aria-hidden="true" style={{ height: (events.length - end) * rowHeight }} />
      {menu &&
        createPortal(
          <div
            ref={popup}
            role="group"
            aria-label="Cell actions"
            className="cell-pop"
            style={{ left: menu.x, top: menu.y }}
          >
            <small title={menu.value}>{menu.value}</small>
            <button
              onClick={() => {
                void navigator.clipboard
                  .writeText(menu.value)
                  .catch(() => onError("Could not copy this value."));
                setMenu(undefined);
              }}
            >
              <Copy />
              Copy value
            </button>
            {[false, true].map((exclude) => (
              <button
                key={String(exclude)}
                onClick={() => {
                  filter({ column: menu.column, value: menu.value, exclude });
                  setMenu(undefined);
                }}
              >
                {exclude ? <FilterX /> : <Filter />}
                {exclude ? "Exclude" : "Include"} this{" "}
                {menu.column === "source" ? "source table" : columnLabels[menu.column].toLowerCase()}
              </button>
            ))}
          </div>,
          document.body,
        )}
    </div>
  );
});

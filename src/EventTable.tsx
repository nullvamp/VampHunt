import {
  memo,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type UIEvent,
} from "react";
import { Check, Eye, Plus } from "lucide-react";
import { eventLabel } from "./recordFields";
import { utcTime } from "./utc";
import { UtcText } from "./UtcTime";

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

type Props = {
  events: TimelineEvent[];
  selectedEvents: number[];
  visibleColumns: string[];
  eventDensity: "compact" | "comfortable";
  textSize: number;
  toggleEvent: (id: number) => void;
  inspectEvent: (id: number) => void;
};

function EventTime({ value }: { value: string | null }) {
  const time = value && utcTime(value);
  return (
    <span className="event-time" title={time ? time.full : value ?? ""}>
      {time ? (
        <>
          <span>{time.label.slice(0, 11)}</span>
          <span>{time.label.slice(11)}</span>
        </>
      ) : (
        (value ?? "—")
      )}
    </span>
  );
}

export const EventTable = memo(function EventTable({
  events,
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
  const position = useRef({ row: 0, atEnd: false });
  const overscan = 8;
  const start = Math.min(events.length, Math.max(0, firstRow - overscan));
  const end = Math.min(
    events.length,
    firstRow + Math.ceil(height / rowHeight) + overscan,
  );

  useLayoutEffect(() => {
    const el = table.current!;
    const measure = () => setHeight(el.clientHeight);
    const observer = new ResizeObserver(measure);
    observer.observe(el);
    measure();
    return () => observer.disconnect();
  }, []);
  useLayoutEffect(() => {
    table.current!.scrollTop = 0;
    position.current = { row: 0, atEnd: false };
    setFirstRow(0);
  }, [events]);
  useLayoutEffect(() => {
    const el = table.current!;
    el.scrollTop = position.current.atEnd
      ? el.scrollHeight
      : position.current.row * rowHeight;
    setFirstRow(Math.floor(el.scrollTop / rowHeight));
  }, [rowHeight]);
  function onScroll(event: UIEvent<HTMLDivElement>) {
    const el = event.currentTarget;
    const row = el.scrollTop / rowHeight;
    position.current = {
      row,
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
        {visibleColumns.includes("time") && (
          <span className="event-time">
            <strong>TIME UTC</strong>
          </span>
        )}
        {visibleColumns.includes("type") && (
          <span className="event-kind">
            <strong>TYPE</strong>
          </span>
        )}
        {visibleColumns.includes("host") && (
          <span className="event-entity">
            <strong>HOST</strong>
          </span>
        )}
        {visibleColumns.includes("user") && (
          <span className="event-entity">
            <strong>USER</strong>
          </span>
        )}
        {visibleColumns.includes("process") && (
          <span className="event-process">
            <strong>PROCESS</strong>
          </span>
        )}
        {visibleColumns.includes("path") && (
          <span className="event-path">
            <strong>PATH</strong>
          </span>
        )}
        {visibleColumns.includes("summary") && (
          <span className="event-summary">
            <strong>EVENT</strong>
          </span>
        )}
        {visibleColumns.includes("source") && (
          <span className="event-source">
            <strong>SOURCE</strong>
          </span>
        )}
      </div>
      <div aria-hidden="true" style={{ height: start * rowHeight }} />
      {events.slice(start, end).map((event) => (
        <div
          className={`event-row ${selection.has(event.id) ? "selected" : ""}`}
          key={event.id}
        >
          <span className="row-actions">
            <button
              className={
                selection.has(event.id) ? "select-row active" : "select-row"
              }
              title="Add event to finding selection"
              aria-label="Select event for finding"
              aria-pressed={selection.has(event.id)}
              onClick={() => toggleEvent(event.id)}
            >
              {selection.has(event.id) ? (
                <Check size={15} />
              ) : (
                <Plus size={15} />
              )}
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
          {visibleColumns.includes("time") && (
            <EventTime value={event.timestamp_utc} />
          )}
          {visibleColumns.includes("type") && (
            <span className="event-kind" title={event.event_type}>
              {eventLabel(event.event_type)}
            </span>
          )}
          {visibleColumns.includes("host") && (
            <span className="event-entity" title={event.host ?? ""}>
              {event.host ?? "—"}
            </span>
          )}
          {visibleColumns.includes("user") && (
            <span className="event-entity" title={event.user ?? ""}>
              {event.user ?? "—"}
            </span>
          )}
          {visibleColumns.includes("process") && (
            <span className="event-process" title={event.process ?? ""}>
              {event.process ?? "—"}
            </span>
          )}
          {visibleColumns.includes("path") && (
            <span className="event-path" title={event.path ?? ""}>
              {event.path ?? "—"}
            </span>
          )}
          {visibleColumns.includes("summary") && (
            <span className="event-summary" title={event.summary}>
              <UtcText text={event.summary} />
            </span>
          )}
          {visibleColumns.includes("source") && (
            <span
              className="event-source"
              title={`${event.source_table}\n${event.source_row_id}`}
            >
              <span>{event.source_table}</span>
              <small>{event.source_row_id}</small>
            </span>
          )}
        </div>
      ))}
      <div
        aria-hidden="true"
        style={{ height: (events.length - end) * rowHeight }}
      />
    </div>
  );
});

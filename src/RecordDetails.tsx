import { useMemo, useState } from "react";
import { ChevronDown, Clock3, Database, FileText, FolderOpen, ListTree, Network, Terminal, UserRound } from "lucide-react";
import { AuditRecords } from "./AuditRecords";
import { SocketAddresses } from "./LinuxContext";
import { UtcText, UtcTime } from "./UtcTime";
import { organize, plainLabel, type Fields, type Item } from "./recordFields";
import "./RecordDetails.css";

const sections = [
  ["identity", "Overview", FileText],
  ["times", "Timestamps", Clock3],
  ["connection", "Connection", Network],
  ["process", "Process and command", Terminal],
  ["account", "Account", UserRound],
  ["files", "Files and paths", FolderOpen],
  ["details", "Record details", ListTree],
  ["origin", "Source", Database],
] as const;

type Props = {
  table: string;
  fields: Fields;
  database: string;
  reference: string;
  original: boolean;
};

function TextValue({ text, exact }: { text: string; exact: boolean }) {
  const [expanded, setExpanded] = useState(false);
  const short = !expanded && text.length > 520;
  const shown = short ? text.slice(0, 520) : text;
  return <div className="record-text">
    <bdi>{exact ? shown : <UtcText text={shown} />}{short && "…"}</bdi>
    {text.length > 520 && <button type="button" aria-expanded={expanded}
      onClick={() => setExpanded(!expanded)}>
      {expanded ? "Show less" : "Show full value (" + text.length.toLocaleString("en-US") + " characters)"}
    </button>}
  </div>;
}

function ValueList({ value, exact, depth = 0 }: { value: unknown; exact: boolean; depth?: number }) {
  const [limit, setLimit] = useState(10);
  if (!value || typeof value !== "object")
    return <TextValue text={value == null ? "NULL" : value === "" ? '""' : String(value)} exact={exact} />;
  if (depth > 4) return <span>See original fields for the full value.</span>;
  const entries = Object.entries(value);
  const array = Array.isArray(value);
  if (!entries.length) return <span>{array ? "[]" : "{}"}</span>;
  return <div className="record-list">
    {entries.slice(0, limit).map(([key, part], i) =>
      <div key={key} className={array ? "record-sequence" : "record-property"}>
        <span>{array ? i + 1 : plainLabel(key)}</span>
        <ValueList value={part} exact={exact} depth={depth + 1} />
      </div>)}
    {entries.length > limit && <button type="button" onClick={() => setLimit(limit + 40)}>
      Show {Math.min(40, entries.length - limit)} more · {entries.length - limit} left
    </button>}
  </div>;
}

function Row({ item, fields, original, table }: Pick<Props, "fields" | "original" | "table"> & { item: Item }) {
  const { key, value } = item;
  const large = value != null && typeof value === "object" || String(value).length > 76 ||
    ["records", "address_interpretations", "CommandLine", "ParentCommandLine", "ScriptBlockText", "message", "command"].includes(key);
  const utc = !original && typeof value==="string" && /(?:_utc|UTC|UtcTime)$/.test(key);
  const content = utc ? <div className="record-text"><UtcTime value={value} /></div> :
    table==="linux_audit" && key==="records" && typeof value==="string"
    ? <AuditRecords text={value} /> :
    ["linux_network","linux_sockets"].includes(table) && key==="address_interpretations" && typeof value==="string"
      ? <SocketAddresses text={value} order={fields.byte_order} />
      : <ValueList value={value} exact={original} />;
  if (Array.isArray(value) && value.length && ["resources","directories","modules","volumes"].includes(key))
    return <details className="record-fold">
      <summary><ChevronDown />{item.label} ({value.length})</summary>{content}
    </details>;
  return <div className="record-row" data-wide={large}>
    <span title={key}>{item.label}</span>{content}
  </div>;
}

function compareTimestamps({ rows, original }: { rows: Item[]; original: boolean }) {
  const timeFields = ["created","modified","accessed","changed"];
  const [before, after] = ["undo_times","redo_times"].map(key => rows.find(r => r.key===key)?.value as Fields | undefined);
  const keys = timeFields.filter(key => before?.[key] || after?.[key]);
  // Use ordinary rows for other layouts, including future versions.
  if(!keys.length || [before, after].some(row => row!=null &&
    (typeof row!=="object" || Object.keys(row).some(key=>!timeFields.includes(key)))))return null;
  return <table className="record-compare">
    <thead><tr><th scope="col">Time</th><th scope="col">Before (undo)</th><th scope="col">After (redo)</th></tr></thead>
    <tbody>{keys.map(key=><tr key={key}>
      <th scope="row">{key==="changed"?"Record changed":plainLabel(key)}</th>
      {[before,after].map((row,i)=><td key={i}>
        {row?.[key] ? <ValueList value={row[key]} exact={original} /> : <span>Not recorded</span>}
      </td>)}
    </tr>)}</tbody>
  </table>;
}

export function RecordDetails({ table, fields, database, reference, original }: Props) {
  const { items, note } = useMemo(() => organize(table,fields), [table,fields]);
  const [raw, setRaw] = useState(false);
  return <div className="record-details">
    {sections.map(([group,title,Icon]) => {
      const rows=items.filter(item=>item.group===group);
      if(!rows.length && (group!=="identity" || !note))return null;
      const pair = group==="times" && table==="ntfs_log_records" ? compareTimestamps({rows,original}) : null;
      return <section key={group}>
        <h4><Icon aria-hidden="true" />{group==="identity" && table==="prefetch_data" ? "Execution history" : title}</h4>
        {pair}
        {rows.filter(item=>!pair || !["undo_times","redo_times"].includes(item.key)).map(item=><Row key={String(item.nested)+item.key} {...{item,fields,original,table}} />)}
        {group==="identity" && note && <p>{note}</p>}
      </section>;
    })}
    <details className="record-raw" onToggle={e=>setRaw(e.currentTarget.open)}>
      <summary><ChevronDown aria-hidden="true" />Source and original fields</summary>
      {raw && <>
        <div className="record-origin">
          <div>Database <bdi>{database}</bdi></div>
          <div>Table <bdi>{table}</bdi></div>
          <div>Row reference <bdi>{reference}</bdi></div>
        </div>
        {Object.entries(fields).map(([key,value])=>
          <div className="record-row" data-wide="true" key={key}>
            <span>{key}</span><ValueList value={value} exact />
          </div>)}
      </>}
    </details>
  </div>;
}


import { ChevronRight, Clock3, Cpu, Server } from "lucide-react";

type Confidence = "Confirmed" | "Inferred" | "Conflicting" | "Unknown";
export type HostContext = {
  root: string;
  host?: string;
  timezone?: string;
  time_status: Confidence;
  byte_order?: "big" | "little";
  order_status: Confidence;
  matches: number;
  time_checks: string[];
  order_checks: string[];
  warnings: string[];
};

function Checks({ title, notes }: { title: string; notes: string[] }) {
  return <div>
    <strong>{title}</strong>
    <ul>{notes.map((note, i) => <li key={i}>{note}</li>)}</ul>
  </div>;
}

export function LinuxContext({ hosts }: { hosts?: HostContext[] }) {
  if (!hosts?.length) return null;
  return <div className="linux-hosts">
    {hosts.map(item => <details key={item.root} className="linux-host">
      <summary>
        <span><Server size={15}/><b>{item.host || item.root || "Linux evidence"}</b></span>
        <span><Clock3 size={15}/>Time zone <b>{item.timezone || "Unresolved"}</b>
          <small data-state={item.time_status}>{item.time_status}</small>
        </span>
        <span><Cpu size={15}/>Byte order <b>{item.byte_order === "big" ? "Big-endian" : item.byte_order === "little" ? "Little-endian" : "Unresolved"}</b>
          <small data-state={item.order_status}>{item.order_status}</small>
        </span>
        <span className="check-label">View checks<ChevronRight size={15}/></span>
      </summary>
      <div className="host-checks">
        <p>Source folder <b>{item.root || "Collection root"}</b> · {item.matches.toLocaleString()} matching {item.matches === 1 ? "event" : "events"}</p>
        <Checks title="Clock checks" notes={item.time_checks}/>
        <Checks title="Address checks" notes={item.order_checks}/>
        {item.warnings.map((note, i) => <p key={i}>{note}</p>)}
        <p>Original values stay in the source record. Unknown or conflicting values are left unresolved.</p>
      </div>
    </details>)}
  </div>;
}

export function SocketAddresses({ text, order }: { text: string; order: unknown }) {
  let values: Record<string, unknown>;
  try {
    values = JSON.parse(text);
    if (!values || typeof values !== "object") return <>{text}</>;
  } catch { return <>{text}</>; }
  const rows = [["raw", "Collected"], ["little", "Little-endian"], ["big", "Big-endian"]];
  return <div className="socket-addresses">
    {order === "unresolved" && <p>Byte order unresolved. Compare both possible readings below.</p>}
    <table>
      <thead><tr><th>Reading</th><th>Local</th><th>Peer</th></tr></thead>
      <tbody>{rows.map(([key, label]) => <tr key={key} data-selected={key === order}>
        <th>{label}</th>
        <td>{String(values[key + "_local"] ?? "")}</td>
        <td>{String(values[key + "_peer"] ?? "")}</td>
      </tr>)}</tbody>
    </table>
  </div>;
}

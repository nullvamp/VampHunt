import { Fragment, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Blocks, Braces, ChevronDown, Copy, Database, ListTree, ScanSearch } from "lucide-react";
import { UtcText } from "./UtcTime";
import { formatSource } from "./formatSource";
import "./MatchDetails.css";

type Details = {
  reason: string;
  sections: { title: string; fields: [string, string][] }[];
  records: { database: string; table: string; row: string }[];
  more: boolean;
};
type SourcePart = { text: string; more: boolean; details?: Details | null };

function detailsText(d: Details) {
  return [
    d.reason,
    ...d.sections.map(({ title, fields }) =>
      [title, ...fields.map(([key, value]) => key + ": " + value)].join("\n"),
    ),
    ...d.records.map(({ database, table, row }) =>
      [database, table, row && "Row " + row].filter(Boolean).join(" · "),
    ),
    d.more ? "More fields in the raw source." : "",
  ].filter(Boolean).join("\n\n");
}

function Field({ label, value }: { label: string; value: string }) {
  if ((label === "Key path" || label === "Value data") && value.length < 4096 && value.includes("\\")) {
    const parts = value.split("\\");
    const leaf = parts.pop()!;
    return <>
      {parts.map((part, index) => <Fragment key={index}>{part}\<wbr /></Fragment>)}
      {label === "Value data" && /\.exe$/i.test(leaf) ? <mark>{leaf}</mark> : leaf}
    </>;
  }
  return <UtcText text={value} />;
}

export function MatchedSource({ casePath, id }: { casePath: string; id: number }) {
  const [part, setPart] = useState(0);
  const [source, setSource] = useState<SourcePart>();
  const [details, setDetails] = useState<Details | null>();
  const [raw, setRaw] = useState(false);
  const [original, setOriginal] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [retry, setRetry] = useState(0);
  const flash = useRef(0);

  useEffect(() => () => window.clearTimeout(flash.current), []);
  useEffect(() => {
    let stale = false;
    setSource(undefined);
    setError("");
    invoke<SourcePart>("detection_source", { casePath, leadId: id, part })
      .then(value => {
        if (stale) return;
        setSource(value);
        if (!part) setDetails(value.details);
      })
      .catch(reason => { if (!stale) setError(String(reason)); });
    return () => { stale = true; };
  }, [casePath, id, part, retry]);

  async function copy(text: string) {
    window.clearTimeout(flash.current);
    try {
      await navigator.clipboard.writeText(text);
      setMessage("Copied");
    } catch {
      setMessage("Clipboard unavailable. Select the text and press Ctrl+C.");
    }
    flash.current = window.setTimeout(() => setMessage(""), 2300);
  }
  const copyValue = (value: string, label: string) => (
    <button type="button" className="match-copy" title={"Copy " + label}
      aria-label={"Copy " + label} onClick={() => void copy(value)}>
      <Copy size={15} />
    </button>
  );
  const hasFields = details && (details.reason || details.sections.length || details.records.length);
  const structured = hasFields && !raw ? details : null;
  const paged = part > 0 || !!source?.more;
  const canFormat = !!details && !paged;
  const rawLabel = details ? "Raw JSON" : "Raw source";
  const copyLabel = structured ? "Copy details" : paged ? "Copy part" : details ? "Copy JSON" : "Copy source";
  const text = source?.text ?? "";
  return (
    <div className="match-inspector">
      {(source || details) && (
        <div className="match-bar">
          {hasFields ? <button type="button" aria-pressed={!raw}
            onClick={() => setRaw(false)}><ListTree size={16} />Details</button> : null}
          <button type="button" aria-pressed={!structured}
            onClick={() => setRaw(true)}><Braces size={16} />{rawLabel}</button>
          <span role="status">{message}</span>
          {!structured && canFormat && (
            <button type="button" className="match-option" aria-pressed={!original}
              onClick={() => setOriginal(!original)}>Format JSON</button>
          )}
          {!structured && !canFormat && (
            <button type="button" className="match-option" aria-pressed={original}
              onClick={() => setOriginal(!original)}>Original times</button>
          )}
          <button type="button" disabled={!structured && !text} className="match-copy-all"
            aria-label={copyLabel} title={copyLabel}
            onClick={() => void copy(structured ? detailsText(structured) : text)}>
            <Copy size={15} />
          </button>
        </div>
      )}
      {structured ? (
        <div className="match-fields">
          {structured.reason && <section>
            <h4><ScanSearch size={17} />Why it matched</h4>
            <p><UtcText text={structured.reason} /></p>
          </section>}
          {structured.sections.map(({ title, fields }, index) => (
            <section key={index}>
              <h4><Blocks size={16} />{title}</h4>
              <dl>{fields.map(([key, value], i) => (
                <div key={i}>
                  <dt>{key}</dt>
                  <dd><code><Field label={key} value={value} /></code>{copyValue(value, key)}</dd>
                </div>
              ))}</dl>
            </section>
          ))}
          {!!structured.records.length && <section>
            <h4><Database size={16} />Source {structured.records.length === 1 ? "record" : "records"}</h4>
            {structured.records.map(({ database, table, row }, i) => (
              <details className="match-reference" key={i}>
                <summary>
                  {database && <span>Database <code>{database.split(/[\\/]/).pop()}</code><ChevronDown size={15} /></span>}
                  {table && <span>Table <code>{table}</code></span>}
                  {row && <span>Row ID <code>{row}</code></span>}
                </summary>
                {database && <div><code>{database}</code>{copyValue(database, "database path")}</div>}
              </details>
            ))}
          </section>}
          {structured.more && <p>Open Raw JSON to see all fields.</p>}
        </div>
      ) : (
        <div className="match-raw">
          {paged && <div className="lead-pages">
            <button disabled={!part} onClick={() => setPart(part - 1)}>Previous part</button>
            Part {part + 1}
            <button disabled={!source?.more} onClick={() => setPart(part + 1)}>Next part</button>
          </div>}
          {error ? (
            <p className="load-status" role="alert">{error}
              <button onClick={() => setRetry(retry + 1)}>Retry</button>
            </p>
          ) : source ? (
            text ? <pre key={part} tabIndex={0}>{canFormat ? (original ? text : formatSource(text)) :
              original ? text : <UtcText text={text} />}</pre> : <p>No saved source text.</p>
          ) : <span className="load-status" role="status">Loading source…</span>}
        </div>
      )}
    </div>
  );
}

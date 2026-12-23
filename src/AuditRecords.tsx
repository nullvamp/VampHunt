import { useState } from "react";

type AuditRecord = {
  file?: string;
  line: number;
  type: string;
  fields: Record<string, string>;
};

function readLines(text: string): AuditRecord[] | null {
  try {
    const data: unknown = JSON.parse(text);
    if (!Array.isArray(data) || !data.length) return null;
    return data.every(row =>
      Number.isSafeInteger(row?.line) && typeof row.type === "string" &&
      (row.file === undefined || typeof row.file === "string") &&
      row.fields && typeof row.fields === "object" && !Array.isArray(row.fields) &&
      Object.values(row.fields).every(value => typeof value === "string")
    ) ? data : null;
  } catch {
    return null;
  }
}

export function AuditRecords({ text }: { text: string }) {
  const [limit, setLimit] = useState(20);
  const rows = readLines(text);
  if (!rows) return <>{text}</>;
  return (
    <div className="audit-lines">
      {rows.slice(0, limit).map(({ file, line, type, fields }) => (
        <details key={JSON.stringify([file,line])}>
          <summary>{type} <span>{file && file + " · "}Line {line}</span></summary>
          {Object.entries(fields).map(([field, value]) => (
            <div key={field}><span>{field}</span> {value}</div>
          ))}
          {!Object.keys(fields).length && <span>No additional fields</span>}
        </details>
      ))}
      {limit < rows.length && (
        <button type="button" onClick={() => setLimit(limit + 20)}>
          Show {Math.min(20, rows.length - limit)} more
        </button>
      )}
    </div>
  );
}

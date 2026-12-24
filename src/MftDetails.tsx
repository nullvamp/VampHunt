import { useState } from "react";
import { ChevronDown, Clock3, File, Folder, Globe, Layers } from "lucide-react";
import { fileFlags, timePairs, zoneName, type MftDetail, type MftFields } from "./mft";
import "./mft.css";

type Props = {
  table: string;
  fields: MftFields;
  mft?: MftDetail;
  database: string;
  reference: string;
  original: boolean;
};

const text = (v: unknown) => v == null ? "" : String(v);
const bytes = (v: unknown) => typeof v === "number" ? v.toLocaleString("en-US") + " bytes" : "";
const isZone = (s: MftFields) => text(s.attribute_name).toLowerCase() === "zone.identifier";

function Field({ label, value }: { label: string; value: unknown }) {
  if (value == null || value === "") return null;
  return <div className="mft-field"><span>{label}</span><bdi>{text(value)}</bdi></div>;
}

function Stamp({ time, precise }: {
  time: ReturnType<typeof timePairs>[number]["si"];
  precise: boolean;
}) {
  if (!time) return <td><span className="mft-empty">Not recorded</span></td>;
  if (!time.seconds) return <td>{time.raw}</td>;
  return <td title={time.raw} aria-label={time.raw}>
    <span>{time.seconds.slice(0, 10)}</span>
    <span>{time.seconds.slice(11)}{precise && time.fraction && <span className="mft-fraction">{time.fraction}</span>}</span>
  </td>;
}

function Times({ record, name, original }: { record: MftFields; name?: MftFields; original: boolean }) {
  const pairs = timePairs(record, name);
  const differences = pairs.filter(row => row.different).length;
  return <section>
    <h4><Clock3 />Timestamps <small>UTC</small></h4>
    <table aria-label="MFT timestamps in UTC">
      <thead><tr>
        <th scope="col">File activity</th>
        <th scope="col" title="$STANDARD_INFORMATION">Standard information<small>$SI · 0x10</small></th>
        <th scope="col" title="$FILE_NAME">File name<small>$FN · 0x30</small></th>
      </tr></thead>
      <tbody>{pairs.map(({ label, si, fn, different, fractional }) =>
        <tr key={label} data-different={different}>
          <th scope="row">{label}{different && <small>Different</small>}</th>
          <Stamp time={si} precise={original || fractional} />
          <Stamp time={fn} precise={original || fractional} />
        </tr>
      )}</tbody>
    </table>
    <p>The file and each of its names have separate timestamps.
      {differences > 0 && " A difference alone doesn’t prove timestomping."}</p>
  </section>;
}

const zoneNotes: Record<string, string> = {
  nonresident: "The stream is stored outside the MFT. No verified copy was available for this record.",
  unrecognized: "The stream has no readable ZoneTransfer fields.",
  unsupported_encoding: "The stream exists, but its text could not be decoded.",
  ambiguous: "The stream contains duplicate or invalid fields. Check the original text.",
  partial: "The stream contains a URL without a valid zone ID.",
};

function Zone({ stream }: { stream: MftFields }) {
  const status = text(stream.zone_status);
  return <div className="mft-zone">
    {status === "parsed" && <Field label="Zone ID" value={zoneName(stream.zone_id)} />}
    <Field label="Download URL" value={stream.host_url} />
    <Field label="Referrer URL" value={stream.referrer_url} />
    {!status && <p>This result only lists the stream. Parse the original $MFT again to read its contents.</p>}
    {zoneNotes[status] && <p>{zoneNotes[status]}</p>}
    {(stream.zone_text != null || !!stream.source_path) && <details>
      <summary><ChevronDown />Stream evidence</summary>
      <Field label="Stored in" value={stream.source_path || "MFT record"} />
      <Field label="SHA-256" value={stream.sha256} />
      {stream.zone_text != null && <pre>{text(stream.zone_text) || "Empty stream"}</pre>}
    </details>}
  </div>;
}

function RawFields({ fields }: { fields: MftFields }) {
  return <div className="mft-raw">{Object.entries(fields).map(([key, value]) =>
    <Field key={key} label={key} value={value === null ? "NULL" : value === "" ? '""' : value} />
  )}</div>;
}

export function MftDetails({ table, fields, mft, database, reference, original }: Props) {
  const record = mft?.record ?? fields;
  const names = mft?.names ?? [];
  const [index, setIndex] = useState(() => Math.max(0, names.findIndex(n => n.selected === 1)));
  const name = names[index] ?? (table === "mft_file_names" ? fields : undefined);
  const fileName = text(name ? name.file_name : record.file_name);
  const path = text(name ? name.reconstructed_path : record.reconstructed_path);
  const pathStatus = text(name ? name.path_status : record.path_status);
  const streams = mft?.streams ?? (table === "mft_data_attributes" ? [fields] : []);
  const zones = streams.filter(isZone);
  const Icon = record.is_directory === 1 ? Folder : File;
  const namespace = ["POSIX", "Win32", "DOS short name", "Win32 and DOS"][Number(name?.namespace ?? -1)];
  return <div className="mft-details">
    <section className="mft-identity">
      <h4><Icon /><bdi>{fileName || "No file name"}</bdi></h4>
      {path ? <bdi className="mft-path">{path.split(/(?<=[\\/])/).map((part, i) =>
        <span key={i}>{part}<wbr /></span>)}</bdi> : pathStatus && <p>Path unavailable · {pathStatus}</p>}
      <div className="mft-meta">
        {record.in_use != null && <span data-free={record.in_use === 0}>{record.in_use === 1 ? "In use" : "Unallocated"}</span>}
        {record.is_directory !== 1 && record.file_size != null && <span>{bytes(record.file_size)}</span>}
        {record.mft_sequence_number != null && <span>Sequence {text(record.mft_sequence_number)}</span>}
      </div>
      {names.length > 1 && <details className="mft-names">
        <summary><ChevronDown />Compare another file name ({names.length})</summary>
        {names.map((item, i) => <button type="button" key={i} aria-pressed={i === index}
          onClick={event => {
            setIndex(i);
            const menu = event.currentTarget.closest("details");
            if (menu) { menu.open = false; menu.querySelector("summary")?.focus(); }
          }}>
          <bdi>{text(item.reconstructed_path || item.file_name)}</bdi>
          <span>{item.is_primary === 1 ? "Primary" : item.namespace === 2 ? "DOS" : "Alternate"}</span>
        </button>)}
      </details>}
    </section>
    <Times record={record} name={name} original={original} />
    <section>
      <h4><Globe />Zone.Identifier <small>Mark of the Web</small></h4>
      {zones.length ? zones.map((stream, i) => <Zone key={i} stream={stream} />)
        : <p>{mft ? "No Zone.Identifier stream was listed for this record." : "Stream details are unavailable in this result."}</p>}
    </section>
    <section>
      <h4><Layers />Record details</h4>
      <Field label="Record number" value={record.record_number} />
      <Field label="Volume" value={record.volume_letter} />
      <Field label="Parent record" value={name?.parent_record == null ? null :
        text(name.parent_record) + (name.parent_sequence == null ? "" : " · Sequence " + text(name.parent_sequence))} />
      <Field label="Name type" value={namespace} />
      <Field label="Path source" value={path && pathStatus} />
      <Field label="File attributes" value={fileFlags(record.file_attributes)} />
      <Field label="Base record" value={record.base_reference} />
      <Field label="MFT offset" value={bytes(record.source_offset)} />
      {streams.length > 0 && <div className="mft-streams">
        <strong>Alternate data streams ({streams.length})</strong>
        {streams.map((stream, i) => <div key={i} data-selected={stream.selected === 1}>
          <bdi>{text(stream.attribute_name)}</bdi><span>{bytes(stream.size)}
          {stream.resident != null && (stream.resident === 1 ? " · Resident" : " · Nonresident")}</span>
        </div>)}
      </div>}
    </section>
    <details className="mft-source">
      <summary><ChevronDown />Source and original fields</summary>
      <Field label="MFT file" value={mft?.source} />
      <Field label="Database" value={database} />
      <Field label="Table" value={table} />
      <Field label="Row reference" value={reference} />
      <RawFields fields={fields} />
    </details>
  </div>;
}

import { utcTime } from "./utc.ts";

export type MftFields = Record<string, unknown>;
export type MftDetail = {
  record: MftFields;
  names: MftFields[];
  streams: MftFields[];
  source?: string | null;
};

export const isMft = (table: string) =>
  ["mft_records", "mft_file_names", "mft_data_attributes"].includes(table);

const timeFields = [
  ["Created", "created"],
  ["Modified", "modified"],
  ["Accessed", "accessed"],
  ["Record changed", "mft_modified"],
] as const;

function readTime(value: unknown) {
  if (typeof value !== "string" || !value) return;
  const time = utcTime(value);
  if (!time) return { raw: value };
  const seconds = time.label.slice(0, 19);
  const fraction = time.full.slice(19, -4);
  // Comparing Date objects would lose every digit after the third.
  return {
    raw: value, seconds, fraction,
    key: seconds + fraction.replace(/0+$/, "").replace(/\.$/, ""),
  };
}

export function timePairs(record: MftFields, name?: MftFields) {
  return timeFields.map(([label, key]) => {
    const si = readTime(record[key + "_time"]);
    const fn = readTime(name ? name[key] : record["filename_" + key]);
    const different = !!(si?.key && fn?.key && si.key !== fn.key);
    return { label, si, fn, different, fractional: different && si?.seconds === fn?.seconds };
  });
}

export function zoneName(id: unknown) {
  if (typeof id !== "number") return "Not recorded";
  const zones = ["Local machine", "Local intranet", "Trusted sites", "Internet", "Restricted sites"];
  return id + " · " + (zones[id] ?? "Unknown zone");
}

export function fileFlags(value: unknown) {
  if (typeof value !== "number") return;
  const bits: [number, string][] = [
    [1, "Read-only"], [2, "Hidden"], [4, "System"], [16, "Directory"], [32, "Archive"],
    [64, "Device"], [128, "Normal"], [256, "Temporary"], [512, "Sparse"],
    [1024, "Reparse point"], [2048, "Compressed"], [4096, "Offline"],
    [8192, "Not indexed"], [16384, "Encrypted"], [32768, "Integrity stream"],
  ];
  const labels = bits.filter(([bit]) => value & bit).map(([, label]) => label);
  return [...labels, "0x" + value.toString(16).toUpperCase().padStart(4, "0")].join(" · ");
}

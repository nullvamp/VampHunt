// Keep fractions as text. JavaScript Date would truncate forensic timestamps
// to milliseconds, and parsing a zone-less string would use the PC's clock.
const stamp =
  /^(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(\.\d+)?(?: ?(Z|UTC|[+-]\d\d:?\d\d))?$/i;
const embedded =
  /\b\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)? ?(?:Z|UTC|[+-]\d\d:?\d\d)\b/gi;

export function utcTime(value: string) {
  const match = stamp.exec(value);
  if (!match) return;
  const [, day, clock, fraction = "", offset = "Z"] = match;
  const local = day + "T" + clock;
  const date = new Date(local + "Z");
  if (!Number.isFinite(date.getTime()) || !date.toISOString().startsWith(local))
    return;
  if (/^[+-]/.test(offset)) {
    const hours = Number(offset.slice(1, 3));
    const minutes = Number(offset.slice(-2));
    if (hours > 23 || minutes > 59) return;
    const sign = offset[0] === "+" ? 1 : -1;
    date.setUTCMinutes(date.getUTCMinutes() - sign * (hours * 60 + minutes));
  }
  if (date.getUTCFullYear() < 0 || date.getUTCFullYear() > 9999) return;
  const seconds = date.toISOString().slice(0, 19).replace("T", " ");
  return { label: seconds + " UTC", full: seconds + fraction + " UTC" };
}

// Only explicitly zoned timestamps qualify inside a larger string. Leave
// dates, unzoned local times, record IDs and all surrounding text alone.
export function utcParts(text: string) {
  const parts: (string | NonNullable<ReturnType<typeof utcTime>>)[] = [];
  let start = 0;
  for (const match of text.matchAll(embedded)) {
    const time = utcTime(match[0]);
    if (!time || time.label === match[0]) continue;
    const index = match.index!;
    if (index > start) parts.push(text.slice(start, index));
    parts.push(time);
    start = index + match[0].length;
  }
  if (!start) return;
  if (start < text.length) parts.push(text.slice(start));
  return parts;
}

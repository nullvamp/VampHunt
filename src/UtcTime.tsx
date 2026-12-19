import { utcParts, utcTime } from "./utc";

export function UtcTime({ value }: { value: string }) {
  const time = utcTime(value);
  return time ? <time title={time.full}>{time.label}</time> : value;
}

export function UtcText({ text }: { text: string }) {
  const parts = utcParts(text);
  if (!parts) return text;
  return parts.map((part, index) =>
    typeof part === "string" ? (
      part
    ) : (
      <time key={index} title={part.full}>
        {part.label}
      </time>
    ),
  );
}

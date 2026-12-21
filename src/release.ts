export type CheckSchedule = {
  checkedAt: number;
  nextCheck: number;
  limits: number;
};

export function autoCheckAt(
  schedule: CheckSchedule,
  checkedVersion: string | undefined,
  installedVersion: string,
  now = Date.now(),
) {
  const { checkedAt, nextCheck, limits } = schedule;
  if (limits) return limits <= 3 ? nextCheck : undefined;
  const due = checkDue(checkedAt, checkedVersion, installedVersion, now);
  return Math.max(nextCheck, due ? now : checkedAt + 86_400_000);
}

export function countdown(deadline: number, now = Date.now()) {
  const seconds = Math.ceil((deadline - now) / 1000);
  if (seconds <= 0) return "";
  return Math.floor(seconds / 60) + ":" + String(seconds % 60).padStart(2, "0");
}

export function checkDue(
  lastCheck: number,
  checkedVersion: string | undefined,
  installedVersion: string,
  now = Date.now(),
) {
  return (
    checkedVersion !== installedVersion ||
    now - lastCheck >= 24 * 60 * 60 * 1000
  );
}

// The GitHub release uses SVG headings. Keep the in-app copy plain text.
export function releaseText(markdown: string) {
  return markdown
    .replace(
      /^\[[\w-]+\]: https:\/\/raw\.githubusercontent\.com\/[^\n]+$/gm,
      "",
    )
    .replace(/^### (?:!\[\]\[[\w-]+\] )?/gm, "")
    .replace(/\*\*|\x60/g, "")
    .trim();
}

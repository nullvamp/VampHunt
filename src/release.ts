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
    .replace(/^\[[\w-]+\]: https:\/\/raw\.githubusercontent\.com\/[^\n]+$/gm, "")
    .replace(/^### (?:!\[\]\[[\w-]+\] )?/gm, "")
    .replace(/\*\*|\x60/g, "")
    .trim();
}

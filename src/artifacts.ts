export type Artifact = {
  path: string;
  kind: string;
  parser: string;
  size: number;
  confidence: string;
};

// These formats also occur outside their original platform (Windows OpenSSH,
// Git Bash, Docker Desktop, browser profiles and mounted NTFS volumes).
const shared = new Set([
  "browser-history", "powershell-history", "linux-history", "linux-access",
  "linux-container", "linux-container-log", "mft", "usn", "ntfs-log",
]);
const windows = new Set([
  "evtx", "scheduled-tasks", "defender-history", "windows-search", "timeline",
  "pca", "wer", "wmi", "registry", "amcache", "shimcache", "shimcache-hive",
  "prefetch", "srum", "recycle-bin", "lnk", "jump-lists",
]);

export function parserApplies(parser: string, path: string, system?: string) {
  // Older inventories classified Splunk's application accounts as OS users.
  if (parser === "linux-system" &&
      /(?:^|[\\/])splunk(?:universalforwarder)?[\\/]etc[\\/](?:passwd|group|hostname|os-release)$/i.test(path))
    return false;
  if (system === "Windows" && parser === "linux-access" &&
      /(?:^|[\\/])(?:sudoers|sudoers\.d[\\/][^\\/]+)$/i.test(path))
    return false;
  if (shared.has(parser) || !system || !["Windows", "Linux", "macOS"].includes(system))
    return true;
  if (parser.startsWith("linux-")) return system === "Linux";
  if (parser.startsWith("macos-")) return system === "macOS";
  return !windows.has(parser) || system === "Windows";
}

export function parserInputs(artifacts: Artifact[], root: string, system?: string): Artifact[] {
  const inputs = new Map<string, Artifact>();
  for (const item of artifacts) {
    if (!item.parser || !parserApplies(item.parser, item.path, system)) continue;
    // The native folder parsers only read their usual extensions.
    const batch = item.parser === "scheduled-tasks" ||
      item.parser === "jump-lists" || item.parser === "recycle-bin" ||
      (item.parser === "evtx" && /\.evtx$/i.test(item.path)) ||
      (item.parser === "prefetch" && /\.pf$/i.test(item.path)) ||
      (item.parser === "lnk" && /\.lnk$/i.test(item.path));
    const path = batch ? root : item.path;
    // The Linux audit parser reads the selected log and its sibling rotations together.
    const group = item.parser === "linux-audit" ? path.replace(/[^\\/]+$/, "") : path;
    const key = item.parser + "|" + group.toLowerCase();
    if (!inputs.has(key)) inputs.set(key, { ...item, path });
  }
  return Array.from(inputs.values());
}

export function matchingArtifacts(artifacts: Artifact[], search: string) {
  const term = search.trim().toLowerCase();
  return term ? artifacts.filter((item) =>
    item.kind.toLowerCase().includes(term) || item.path.toLowerCase().includes(term)
  ) : artifacts;
}

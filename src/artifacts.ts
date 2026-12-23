export type Artifact = {
  path: string;
  kind: string;
  parser: string;
  size: number;
  confidence: string;
};

export function parserInputs(artifacts: Artifact[], root: string): Artifact[] {
  const inputs = new Map<string, Artifact>();
  for (const item of artifacts) {
    if (!item.parser) continue;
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

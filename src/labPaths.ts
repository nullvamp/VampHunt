import type { Language } from "./labModel";

export type Root = { path: string; score: number; drive?: string | null; system: string };
export type Volume = {
  folder: string;
  filesystem: string;
  label?: string;
  issue?: string;
  size: number;
  roots?: Root[];
};
export type Layout = { selection?: string; roots?: Root[]; volumes?: Volume[] };
export type Mount = {
  start?: string[];
  root: string;
  system: string;
  drive: string;
  siblings: Record<string, string>;
};

export function bestVolume(volumes: Volume[]) {
  let best = -1,
    score = -1;
  volumes.forEach((v, i) => {
    if (v.issue) return;
    const weight = v.roots?.[0]?.score ?? 0;
    if (weight > score || (score === weight && v.size > volumes[best]?.size)) {
      best = i;
      score = weight;
    }
  });
  return best;
}
export function mapRoot(
  roots: Root[],
  root: Root | undefined,
  letter: string,
  hint?: string,
  fs?: string,
): Mount {
  const drive = letter || root?.drive || "C";
  const inferred =
    fs === "NTFS"
      ? "Windows"
      : fs?.startsWith("ext")
        ? "Linux"
        : /^(APFS|HFS)/i.test(fs ?? "")
          ? "macOS"
          : "Unknown";
  const system =
    root && root.system !== "Unknown"
      ? root.system
      : hint && ["Windows", "Linux", "macOS"].includes(hint)
        ? hint
        : inferred;
  const siblings: Record<string, string> = {};
  // Only combine explicit drive folders under the same parent, never other
  // volumes or other machines in a collection.
  if (root?.drive) {
    const parent = (p: string) => p.slice(0, p.lastIndexOf("/") + 1);
    const duplicate = new Set<string>();
    for (const r of roots) {
      if (!r.drive || r.drive === drive || r.path === root.path || parent(r.path) !== parent(root.path))
        continue;
      if (Object.hasOwn(siblings, r.drive)) duplicate.add(r.drive);
      siblings[r.drive] = r.path;
    }
    for (const d of duplicate) delete siblings[d];
  }
  return { root: root?.path ?? "", drive, system, siblings };
}
export function preferredShell(os: string): Language | undefined {
  if (os === "Windows") return "powershell";
  if (os === "Linux") return "bash";
  if (os === "macOS") return "zsh";
}
export function promptFor(lang: Language, path: string) {
  return lang === "powershell" ? "PS " + path + ">" : path + (lang === "bash" ? " $" : " %");
}
export function consoleText(rows: string[][]) {
  return rows
    .map((r) => r.join("\t"))
    .join("\n")
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069]/g, "�");
}

export type PathItem = { name: string; folder: boolean };
export type FileQuery = { components: string[]; prefix: string };
const reserved = new Set("bin sbin usr lib lib64 dev run proc sys work evidence".split(" "));
// Complete a literal argument only. The reader receives individual directory
// names and a filter. It never receives a command or expands a shell expression.
export function pathRequest(line: string, cwd: string, language: Language, mount: Mount) {
  const arg = /(?:^|\s)(?:'([^']*)|"([^"]*)|([^\s'"|;&]*))$/.exec(line);
  if (!arg || !line.trimStart().includes(" ")) return;
  const quote = arg[1] !== undefined ? "'" : arg[2] !== undefined ? '"' : "";
  const token = arg[1] ?? arg[2] ?? arg[3];
  if (/[\x00-\x1f$*?]/.test(token) || token.startsWith("-")) return;
  const windows = language === "powershell";
  const normalize = (s: string) => (windows ? s.replaceAll("\\", "/") : s);
  const path = normalize(token);
  const separator = windows && !token.includes("/") ? "\\" : "/";
  let absolute =
    path.startsWith("/") || (windows && /^[A-Za-z]:\//.test(path))
      ? path
      : normalize(cwd).replace(/\/$/, "") + "/" + path;
  let base = mount.root;
  const raw = absolute.startsWith("/evidence/");
  if (raw) {
    absolute = absolute.slice("/evidence".length);
    base = "";
  } else if (windows) {
    const letter = /^([A-Za-z]):\//.exec(absolute)?.[1]?.toUpperCase();
    if (!letter) return;
    base = letter === mount.drive ? mount.root : mount.siblings[letter];
    if (base === undefined) return;
    absolute = absolute.slice(2);
  } else {
    const top = absolute.split("/")[1];
    if (reserved.has(top)) return;
  }
  const chunks = absolute.split("/");
  const prefix = chunks.pop() ?? "";
  const parts: string[] = [];
  for (const chunk of chunks) {
    if (chunk === ".." && parts.length === 0) return;
    if (chunk === "..") parts.pop();
    else if (chunk && chunk !== ".") parts.push(chunk);
  }
  if (!raw && !windows && parts.length && reserved.has(parts[0])) return;
  const components = [...base.split("/").filter(Boolean), ...parts];
  const stem = token.slice(0, token.length - prefix.length);
  const inRoot = !windows && !parts.length && !raw && base === mount.root;
  const option = ({ name, folder }: PathItem) => {
    // Never substitute shell metacharacters or control bytes from evidence.
    if (!/^[\p{L}\p{N} ._@+-]+$/u.test(name) || (inRoot && reserved.has(name))) return [];
    const value = stem + name + (folder ? separator : "");
    const quoted = !quote && value.includes(" ");
    if (quoted && value.includes("'")) return [];
    const apply = quoted ? "'" + value + "'" : value;
    return [{ label: name + (folder ? separator : ""), type: folder ? "folder" : "file", apply }];
  };
  return { query: { components, prefix }, length: token.length, option };
}

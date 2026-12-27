import hints from "./labHints.json" with { type: "json" };
export const languages = { powershell: "PowerShell", bash: "Bash", zsh: "Zsh", python: "Python", sql: "SQL" } as const;
export type Language = keyof typeof languages;
export const extensions: Record<Language, string> = {
  powershell: "ps1",
  bash: "sh",
  zsh: "zsh",
  python: "py",
  sql: "sql",
};
export type Template = { title: string; description: string; code: string; os?: string };
export function defaultLanguage(platform: string): Language {
  return /^win/i.test(platform) ? "powershell" : /^mac/i.test(platform) ? "zsh" : "bash";
}
// Advisory only. Shell variables, aliases and user functions are resolved by
// the selected interpreter. Never try to run the draft on the host.
export function commandHint(language: Language, code: string): string | undefined {
  if (language === "python" || language === "sql") return;
  const ps = language === "powershell";
  const lines = code.split("\n");
  const defined = new Set<string>();
  for (const line of lines) {
    const definition = /^\s*(?:function\s+([\w.-]+)|([\w.-]+)\s*\(\s*\))/.exec(line);
    if (definition) defined.add((definition[1] || definition[2]).toLowerCase());
  }
  for (const [index, line] of lines.entries()) {
    const command = /^\s*(?:\|\s*|&\s+)?([\w.-]+)(?=\s|$|\|)/.exec(line)?.[1];
    if (!command) continue;
    const key = ps ? command.toLowerCase() : command;
    if (defined.has(key) || !Object.hasOwn(hints, key)) continue;
    if (["ps","get-process","get-service"].includes(key)) return "Offline evidence has no live process or service list. "+hints[key as keyof typeof hints];
    return languages[language] + " · Line " + (index + 1) + " · " + command +
      " isn’t installed in the VM. " + hints[key as keyof typeof hints];
  }
}
export function scriptLanguage(name: string): Language | undefined {
  const ext = name.split(".").at(-1)?.toLowerCase();
  return (Object.keys(extensions) as Language[]).find((k) => extensions[k] === ext);
}
export function templates(language: Language, os?: string): Template[] {
  if (language === "sql")
    return [
      {
        title: "Events by source",
        description: "Count events for each artifact type.",
        code: "SELECT artifact_type, count(*) AS records\nFROM events\nGROUP BY artifact_type\nORDER BY records DESC",
      },
      {
        title: "Recent events",
        description: "Include the event ID to link a row to a finding.",
        code: "SELECT id, timestamp_utc, event_type, summary\nFROM events\nWHERE timestamp_utc IS NOT NULL\nORDER BY vh_ticks(timestamp_utc) DESC, id DESC\nLIMIT 100",
      },
      {
        title: "Processes",
        description: "Count records that mention each process.",
        code: "SELECT process, count(*) AS records\nFROM events\nWHERE process IS NOT NULL\nGROUP BY process\nORDER BY records DESC\nLIMIT 50",
      },
    ];
  if (language === "python") {
    const pattern = (glob: string) =>
      'import vh\n\nfor path in vh.evidence.rglob("' +
      glob +
      '"):\n    if path.is_file():\n        vh.emit({"Path": path, "Length": path.stat().st_size})';
    const scripts: Template[] = [
      { title: "List files", description: "Show every file and its size.", code: pattern("*") },
      {
        title: "Count files",
        description: "Include files in subfolders.",
        code: 'import vh\n\ncount = sum(p.is_file() for p in vh.evidence.rglob("*"))\nvh.emit({"Count": count})',
      },
      {
        title: "Search text",
        description: "Search log files one line at a time.",
        code: 'import re, vh\n\npattern = re.compile(r"failed", re.I)\nfor path in vh.evidence.rglob("*.log"):\n    if path.is_file():\n        with path.open(errors="replace") as log:\n            for n, line in enumerate(log, 1):\n                if pattern.search(line):\n                    vh.emit({"Path": path, "LineNumber": n, "Line": line.rstrip()})',
      },
      {
        title: "Hash a file",
        description: "Replace note.txt with a path in the selected evidence.",
        code: 'import vh\n\npath = vh.evidence / "note.txt"\nvh.emit({"Path": path, "Hash": vh.file_hash(path)})',
      },
      {
        title: "Parsed case events",
        description: "Show up to 20 parsed events in insertion order.",
        code: "import itertools, vh\n\nfor event in itertools.islice(vh.events(), 20):\n    vh.emit(event)",
      },
      {
        title: "Windows event logs",
        os: "Windows",
        description: "Locate EVTX files.",
        code: pattern("*.evtx"),
      },
      {
        title: "Authentication logs",
        os: "Linux",
        description: "Find auth.log and rotated copies.",
        code: pattern("auth.log*"),
      },
      {
        title: "Property lists",
        os: "macOS",
        description: "Locate Apple property lists.",
        code: pattern("*.plist"),
      },
      {
        title: "Read property lists", os: "macOS",
        description: "Read binary and XML property lists directly from this source.",
        code: 'import vh\nfor p in vh.evidence.rglob("*.plist"):\n    if p.is_file():\n        vh.emit({"Path": p, "Value": vh.plist(p)})',
      },
      {
        title: "Read Windows events", os: "Windows",
        description: "Read event IDs and the original XML from Security.evtx.",
        code: 'import vh\nfor p in vh.evidence.rglob("Security.evtx"):\n    for event in vh.evtx(p):\n        vh.emit({"Path": p, **event})',
      },
    ];
    return scripts.sort((a, b) => Number(!!os && b.os === os) - Number(!!os && a.os === os));
  }
  const ps = language === "powershell";
  const match = (glob: string) =>
    ps
      ? 'Get-ChildItem $Evidence -Force -File -Recurse -Filter "' +
        glob +
        '" |\n    Select-Object FullName, Length, LastWriteTime'
      : 'find "$Evidence" -type f -iname "' + glob + '"';
  const items: Template[] = [
    {
      title: "List files",
      description: "List files in this source and all subfolders.",
      code: ps
        ? "Get-ChildItem $Evidence -Force -Recurse -File |\n    Select-Object FullName, Length, LastWriteTimeUtc"
        : 'find "$Evidence" -type f',
    },
    {
      title: "Count files",
      description: "Count files in the selected source and all subfolders.",
      code: ps
        ? "Get-ChildItem $Evidence -Force -Recurse -File |\n    Measure-Object"
        : 'find "$Evidence" -type f -printf . | wc -c',
    },
    {
      title: "Large files",
      description: "Find files larger than 100 MiB.",
      code: ps
        ? "Get-ChildItem $Evidence -Force -Recurse -File |\n    Where-Object Length -gt 100MB |\n    Sort-Object Length -Descending |\n    Select-Object FullName, Length"
        : 'find "$Evidence" -type f -size +100M',
    },
    {
      title: "Modified after a date",
      description:
        "Replace the date to set your UTC cutoff. Check image timestamps before interpreting the results.",
      code: ps
        ? "Get-ChildItem $Evidence -Force -Recurse -File |\n    Where-Object LastWriteTimeUtc -gt '2026-01-01T00:00:00Z' |\n    Select-Object FullName, LastWriteTimeUtc"
        : 'find "$Evidence" -type f -newermt 2026-01-01',
    },
    {
      title: "Find documents",
      description: "Look for PDF files anywhere in the evidence.",
      code: match("*.pdf"),
    },
    {
      title: "Search text",
      description: "Find a literal phrase in log files.",
      code: ps
        ? 'Get-ChildItem $Evidence -Force -Recurse -File -Filter "*.log" |\n    Select-String -SimpleMatch -Pattern "failed"'
        : 'grep -rniF --include="*.log" "failed" "$Evidence" || test $? -eq 1',
    },
    {
      title: "Hash a file",
      description: "Replace note.txt with a path inside the evidence.",
      code: ps ? 'Get-FileHash "$Evidence\\note.txt" -Algorithm SHA256' : 'sha256sum "$Evidence/note.txt"',
    },
    {
      title: "Read a file",
      description: "Read a text file from the selected source.",
      code: ps ? 'Get-Content "$Evidence\\note.txt"' : 'cat "$Evidence/note.txt"',
    },
    { os: "Windows", title: "Windows event logs", description: "Locate EVTX files.", code: match("*.evtx") },
    {
      os: "Linux",
      title: "Authentication logs",
      description: "Find auth.log and rotated copies.",
      code: match("auth.log*"),
    },
    {
      os: "macOS",
      title: "Property lists",
      description: "Locate Apple property lists.",
      code: match("*.plist"),
    },
  ];
  const offline = (name: string, helper: string, cmd: string) => ps
    ? 'Get-ChildItem $Evidence -Force -File -Recurse -Filter "' + name + '" |\n    ForEach-Object { ' + helper + ' $_.FullName }'
    : 'find "$Evidence" -type f -iname "' + name + '" -print0 |\n  while IFS= read -r -d "" f; do\n    vh ' + cmd + ' "$f" || exit $?\n  done';
  items.push(
    { title: "Read Windows events", os: "Windows", description: "Read Security.evtx directly from the evidence.", code: offline("Security.evtx", "Read-VHEvtx", "evtx") },
    { title: "Registry hive roots", os: "Windows", description: "List the top-level keys in each NTUSER.DAT.", code: offline("NTUSER.DAT", "Read-VHHive", "hive") },
    { title: "Read property lists", os: "macOS", description: "Read binary and XML property lists.", code: offline("*.plist", "Read-VHPlist", "plist") },
  );
  if (language === "zsh") items.push({
    title: "Log files by size", os: "Linux",
    description: "Use Zsh glob qualifiers to list log files from largest to smallest.",
    code: 'for f in "$Evidence"/**/*.log(ND.OL); do\n  print -r -- "$f"\ndone',
  });
  if (ps)
    items.splice(
      2,
      0,
      {
        title: "Files by extension",
        description: "Count files for each extension.",
        code: "Get-ChildItem $Evidence -Force -Recurse -File |\n    Group-Object Extension |\n    Sort-Object Count -Descending |\n    Select-Object Count, Name",
      },
      {
        title: "Busiest folders",
        description: "List the ten folders with the most files.",
        code: "Get-ChildItem $Evidence -Force -Recurse -File |\n    Group-Object DirectoryName |\n    Sort-Object Count -Descending |\n    Select-Object -First 10 Count, Name",
      },
    );
  if (ps)
    items.push({
      title: "File hashes by extension",
      description: "Use a function and loop to hash scripts and executables.",
      code: 'function Inspect-File($File) {\n    if ($File.Extension -in ".ps1", ".exe", ".dll") {\n        [PSCustomObject]@{\n            Path = $File.FullName\n            Hash = (Get-VHFileHash $File.FullName).Hash\n        }\n    }\n}\n\nforeach ($file in Get-ChildItem $Evidence -Force -Recurse -File) {\n    Inspect-File $file\n}',
    });
  return items.sort((a, b) => Number(!!os && b.os === os) - Number(!!os && a.os === os));
}
export const fieldLabel: Record<string, string> = {
  FullName: "Path",
  Length: "Bytes",
  LastWriteTime: "Modified",
  LastWriteTimeUtc: "Modified (UTC)",
  LastAccessTime: "Accessed",
  CreationTime: "Created",
  DirectoryName: "Folder",
  LineNumber: "Line no.",
  Hash: "SHA-256",
  timestamp_utc: "Time (UTC)",
  artifact_type: "Artifact",
  event_type: "Event type",
  id: "ID",
};
export type Data = {
  cwd?: string;
  ended?: boolean;
  columns: string[];
  rows: string[][];
  total: number;
  checked: number;
  matched: number;
  more: boolean;
  skipped: number;
  excluded: number;
  warnings: string[];
  exclusions: string[];
  access_log?: string;
  access_error?: string;
  diagnostics?: string;
  time_notice?: string;
};
export type Run = {
  terminal?: string;
  cwd?: string;
  mount?: { root: string; drive: string; system: string };
  source: string;
  volume: number | null;
  volume_folder: string | null;
  language: Language;
  code: string;
  started: string;
  elapsed: number;
  sha256: string;
  preview_sha256?: string;
  environment?: string;
  time_notice?: string;
  diagnostics?: string;
  matched: number;
  skipped: number;
  error?: string;
  save_error?: string;
  access_log?: string;
  excluded?: number;
  more: boolean;
};
export function validRun(r: unknown): r is Run {
  if (!r || typeof r !== "object") return false;
  const v = r as Run;
  return (
    typeof v.code === "string" &&
    (v.access_log == null || typeof v.access_log === "string") &&
    (v.time_notice == null || typeof v.time_notice === "string") &&
    (v.diagnostics == null || typeof v.diagnostics === "string") &&
    typeof v.source === "string" &&
    typeof v.sha256 === "string" &&
    typeof v.started === "string" &&
    typeof v.language === "string" &&
    Object.hasOwn(languages, v.language) &&
    (v.volume === null ||
      (Number.isSafeInteger(v.volume) && v.volume >= 0 && typeof v.volume_folder === "string")) &&
    (v.error == null || typeof v.error === "string") &&
    (v.save_error == null || typeof v.save_error === "string") &&
    (v.error != null ||
      (Number.isSafeInteger(v.matched) && Number.isSafeInteger(v.skipped) && typeof v.more === "boolean"))
  );
}
export function searchRows(rows: string[][], text: string) {
  const q = text.trim().toLowerCase();
  return q ? rows.filter((r) => r.some((c) => c.toLowerCase().includes(q))) : rows;
}
export function sourceLabel(run: Run) {
  if (run.language === "sql") return "Parsed events";
  let name=run.source + (run.volume === null ? "" : " · " + run.volume_folder);
  if (run.mount && typeof run.mount.root==="string" && typeof run.mount.drive==="string") {
    const drive = run.language === "powershell" ? run.mount.drive + ":\\" : "/";
    name+=" · "+(run.mount.root || "Root")+" as "+drive;
  }
  if (run.terminal) name+=" · Terminal";
  return name;
}
export function findingText(run: Run, columns: string[], row: string[]) {
  return [
    "Script Lab · " + languages[run.language] + " · " + run.started,
    sourceLabel(run),
    run.time_notice || "",
    run.diagnostics
      ? "Script produced diagnostic messages. Review the run before relying on the results."
      : "",
    "Script SHA-256  " + run.sha256,
    run.more ? "Result preview limited" : "",
    run.skipped ? "Partial search · " + run.skipped + " skipped" : "",
    run.excluded ? run.excluded + " excluded entries" : "",
    run.access_log || "",
    ...columns.map((c, i) => c + "  " + (row[i] ?? "")),
  ]
    .filter(Boolean)
    .join("\n");
}

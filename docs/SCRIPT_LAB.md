# Script Lab

Open a case and choose **Tools → Script Lab**. The source bar starts with the folder or image selected in Evidence. You can choose a different source here without changing the investigation. **Use case** restores the Evidence selection. For images, check the selected volume.

## Set up once

The Windows x64 release includes the runtime inside VampHunt.exe. On first use VampHunt extracts and verifies it under `%LOCALAPPDATA%\VampHunt\ScriptLab`. Each new VM verifies the files again. A missing or damaged copy is rebuilt locally from the executable. **Updates → Script Lab** shows its status. Use **Recheck** to verify it again.

Enable CPU virtualization and **Windows Hypervisor Platform** if prompted, then restart Windows. A virtual workstation needs access to hardware virtualization from its host.

PowerShell 7, Bash, Zsh and Python run inside Linux. Each editor run or terminal session gets a fresh VM with two virtual CPUs, 1.5 GiB of memory and a temporary working directory. The guest has no network adapter or shared Windows drives. Scripts can run functions, loops, pipelines and installed utilities. Windows-only modules, macOS system services, programs on the analyst PC and online package installation are unavailable. SQL uses a separate read-only case reader and works without the runtime.

## Use the terminal

In **Image explorer**, right-click a folder or file and choose **Open folder
in Script Lab**. The terminal opens at that folder, or the containing folder
for a file. The VM starts when you submit your first command. Opening a
folder does not run its contents.

Choose **Terminal** to explore one folder or image volume. VampHunt checks the directory layout for an operating system and suggests a shell. Check the selected volume, **Evidence root** and drive before you start, especially for a collection from several hosts. You can change the shell, root or drive. Drive letters are local aliases. They may differ from the letters on the original system.

| Evidence | Suggested shell | Try these commands on separate lines |
| --- | --- | --- |
| Windows | PowerShell | `cd C:\Windows\Temp` then `dir -Force` |
| Linux | Bash | `cd /var/log` then `ls -la` |
| macOS | Zsh | `cd /Users` then `ls -la` |

- Press **Enter** to run a command and **Shift+Enter** to add another line. **Tab** suggests commands or literal file paths. Press **Tab** again to accept the selection.
- Use the up and down arrows for recent commands. **Ctrl+L** clears the screen. **Ctrl+C** copies selected text or stops the current command when nothing is selected.
- Your directory, functions and variables stay available between commands. **Reset session**, stopping a command, changing the source, mapping or shell, and switching back to **Editor** discard that session. Idle sessions close after 30 minutes. **History** keeps the submitted commands, including commands from a cleared screen.
- A collection may contain only a few files. If a directory is missing, check the volume and root, then list the parent directory. A path in the image never falls back to your PC. For recorded process activity, use `Get-VHEvent` in PowerShell or `vh events` in Bash and Zsh.

## First search

1. Open **Templates** and choose **Count files**. The evidence OS puts relevant examples first. Any of the four scripting languages can read the selected source.
2. Press **Ctrl+Enter** or choose **Run**. Allow a few seconds for the virtual machine to start. **Stop** ends the run and discards temporary files.
3. Open **Search text** and change the phrase and file pattern. Use **Ctrl+Space** for suggestions. Drag the divider to resize the editor or results.
4. Inspect a result. **Add to finding notes** adds the row, source, time and script hash to the current draft. Review the draft in Report and select supporting events in Event explorer.

**Open** loads a script for review. History also loads code into the editor. Both require you to start the run. Check the current source before reusing code from another investigation. Imported code can read selected evidence and the open case through the helpers. Review it before running it.

## Files and times

The VM exposes the selected folder or volume at `/evidence` as read-only. VampHunt reads the live files on demand without importing the whole volume, booting the image or mounting it in Windows. The guest cannot send host file paths to the evidence reader. Keep the original media write-protected according to your acquisition procedure. An ordinary folder can still change outside VampHunt.

In PowerShell the selected Windows root appears as `C:\` by default. Recognized sibling drive folders such as `Host/C` and `Host/D` can provide additional drive letters. A drive alias works with PowerShell commands. Native Linux tools and .NET file APIs can require the underlying `/evidence` path. PowerShell resolves exact spelling first, then a unique case-insensitive match.

Bash and Zsh start at `/`. Use the original spelling of paths. The VM reserves `/bin`, `/sbin`, `/lib`, `/lib64`, `/usr`, `/dev`, `/proc`, `/sys`, `/run`, `/work` and `/evidence`. For a complete search of the selected volume, including directories masked by the tools, search `"$Evidence"`. Searching `/` can include runtime files. On macOS, missing `/var`, `/etc` and `/tmp` can resolve through `/private`.

The editor uses the same mappings. Choose **Original VM paths** for older shell scripts that expect to start in `/work`. Python starts there automatically. Temporary output in `/work` can use up to 384 MiB and disappears when the VM exits. Use **Save** for scripts and **Export CSV** for results you want to keep.

Mapped Bash and Zsh sessions can follow supported symbolic links within an image root. The file view skips host links, unsupported or out-of-root links, deleted entries, device files, sockets, named pipes and alternate streams. Use Image explorer to inspect those records. The reader reports deliberate exclusions separately from unreadable entries. Expand **Source coverage** or **Partial search** for the first eight examples of each. The full list of issues the reader encountered is stored in the case under `AUDIT/*.access.jsonl`. Each line has a status, a path under `/evidence` and a reason. The history entry includes the log name. Check for a warning if the case could not save the list.

Collected folders use the analyst's Windows permissions. A script cannot elevate access to the host. For images, the reader accesses the selected filesystem directly, including readable system folders. Encrypted volumes require an accessible decrypted copy. Only visited directories and attempted reads contribute to the access log. The terminal caches directory listings, so check previous commands in the session for exclusions. Reset the session to refresh the view. A successful exit alone does not establish coverage.

The guest uses UTC. File access and modification times reflect the selected source when available. The virtual file system uses the Unix epoch as a placeholder for missing or unrepresentable times, local FAT times and inode change times. Do not infer Windows creation or record change times from Linux file properties. Check original local dates in Image explorer. For NTFS use the MFT helper.

### PowerShell

```powershell
function Read-Log($File) {
    foreach ($hit in Select-String -LiteralPath $File.FullName -Pattern 'failed') {
        [pscustomobject]@{
            Path = $File.FullName
            Line = $hit.LineNumber
            Text = $hit.Line
        }
    }
}

foreach ($file in Get-ChildItem $Evidence -File -Force -Recurse -Filter '*.log') {
    Read-Log $file
}
```

### Bash

```bash
set -eu
while IFS= read -r -d '' file; do
    vh hash "$file"
done < <(find "$Evidence" -type f -iname '*.log' -print0)
```

### Zsh

```zsh
for f in "$Evidence"/**/*.log(ND.OL); do
    print -r -- "$f"
done
```

### Python

```python
import vh

for path in vh.evidence.rglob("*.log"):
    if path.is_file():
        vh.emit({"Path": path, "Bytes": path.stat().st_size, "Hash": vh.file_hash(path)})
```

## Offline files

These commands read files from the selected source before or after parsing. Use paths under `/evidence`. The registry key is relative to the root of the hive. Omit it to list the root.

| Source | PowerShell | Bash or Zsh | Python after `import vh` |
| --- | --- | --- | --- |
| Windows events | `Read-VHEvtx $path` | `vh evtx "$path"` | `vh.evtx(path)` |
| Registry hive | `Read-VHHive $path 'Software'` | `vh hive "$path" Software` | `vh.hive(path, 'Software')` |
| Apple XML or binary plist | `Read-VHPlist $path` | `vh plist "$path"` | `vh.plist(path)` |
| SHA-256 | `Get-VHFileHash $path` | `vh hash "$path"` | `vh.file_hash(path)` |

The EVTX reader returns event ID, provider, time, computer, record number and XML. The hive reader lists immediate subkeys and values with their registry types and raw bytes. Binary fields in JSON use base64. Use the parsed case helpers for recovered records or correlated data.

The VM includes `find`, `rg`, `grep`, `file`, `awk`, `sed`, `jq`, `sqlite3`, `sha256sum`, `plistutil`, `hivexml`, `hivexsh` and Python modules `Evtx`, `hivex` and `plistlib`. Search Linux text logs with `rg` or the **Search text** template. Use parsed events for systemd journals. For Apple preferences use `vh plist`. Search for filenames with `find`. Apple services such as Spotlight and live Windows providers are unavailable inside Linux.

The editor warns about common unavailable commands in simple command positions. Commands chosen at runtime are resolved in the guest. In the editor, Bash and Zsh start with `-e` and `pipefail`. PowerShell treats a nonzero native exit as an error by default. Handle expected statuses in your script. For instance, grep uses exit status 1 for an empty search. The following counts matching lines and still reports a read error or missing command.

```bash
{ grep -hiF 'failed' "$Evidence/auth.log" || test $? -eq 1; } | wc -l
```

## Case helpers

These helpers read the **open case**. Selecting another image in Script Lab does not change that case or filter its records. Parse the relevant evidence first. Rule matches come from completed analysis. Calling a helper never starts analysis.

| Data | PowerShell | Bash or Zsh | Python after `import vh` |
| --- | --- | --- | --- |
| Events | `Get-VHEvent` | `vh events` | `vh.events()` |
| MFT records | `Get-VHMftRecord` | `vh mft` | `vh.mft()` |
| Registry values | `Get-VHRegistry` | `vh registry` | `vh.registry()` |
| Relationships | `Get-VHConnection` | `vh connections` | `vh.connections()` |
| Rule matches | `Get-VHRuleMatch` | `vh matches` | `vh.matches()` |

MFT and registry helpers need the original parser databases in the case's PROCESSED folder. Each row includes the event ID, database and source row. Reparse older collections if the relevant source fields are missing.

```powershell
Get-VHMftRecord |
    Where-Object { $_.SI_Created -and $_.FN_Created -and $_.SI_Created -ne $_.FN_Created } |
    Select-Object volume_letter, record_number, file_name, SI_Created, FN_Created
```

`SI_` fields come from Standard Information (0x10). `FN_` fields come from the primary File Name (0x30). Both sets expose Created, Modified, Accessed and RecordChanged. Missing attributes stay empty. Check `FileNames` for other names on the same volume and record, `StandardInformation` for source attributes and `ZoneIdentifiers` for parsed download metadata. A difference between dates is a lead to investigate.

### SQL

Use a single read-only SELECT or WITH query on events, entities and relationships. The reader restricts functions, disables extensions and interrupts long queries after about 45 seconds.

```sql
SELECT id, timestamp_utc, summary
FROM events
WHERE timestamp_utc IS NOT NULL
ORDER BY vh_ticks(timestamp_utc) DESC, id DESC
LIMIT 100
```

## Results and history

PowerShell objects and lines of JSON objects become a table. Mixed output appears as text. Send diagnostics to standard error. A nonzero exit status marks a failed run. **Export CSV** saves the filtered preview, with a leading apostrophe on formula-like cells to protect spreadsheet users. The script controls what it emits. Summarize large searches in the script before printing.

- A script can contain up to 256 KiB of UTF-8 text. Open also accepts UTF-16 with a byte order mark. Line endings are normalized.
- A script run has a 30-minute time limit. The reader bounds directory metadata and reports skipped or unreadable entries.
- The VM captures up to 3 MB of standard output and 16 KB of diagnostics. A table shows up to 2,000 rows, 48 columns and roughly 2.5 MB. Check warnings before drawing conclusions.
- **Save** and **Export CSV** create new files under OUTPUT. Editor drafts are kept in the local profile for this case. Use **Save** to include a copy in a case backup.
- AUDIT stores the submitted code, script hash, source selection, run time, status and result summary. The preview hash covers the captured result. History shows the latest 40 valid entries. Avoid putting secrets in scripts.

## Building the runtime

With Python 3.12, curl and 7-Zip available, run `python scripts/lab/build.py` from the project root. The builder verifies pinned downloads and creates `src-tauri/target/script-lab/ScriptLab-x64.zip`. It checks the result against `scripts/lab/runtime.json`. Use `--pin` only when deliberately changing reviewed inputs. An optional cache directory argument changes the output path. Set `VAMPHUNT_SCRIPT_LAB_PACK` to the resulting archive's absolute path when using a custom cache.

See the [runtime sources and package versions](SCRIPT_LAB_SOURCES.md) and [release instructions](RELEASING.md). Development builds without an embedded runtime retain the manual pack picker.

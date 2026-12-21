<p align="center">
  <img src="docs/vamphunt-logo.svg" width="160" alt="VampHunt logo">
</p>

# VampHunt

VampHunt is a Windows desktop app for reviewing collected forensic evidence.
It runs [Vamparser](https://github.com/nullvamp/Vamparser), stores events in
SQLite and links users, hosts, processes and files. You can check a match
against the original record and include the supporting evidence in a report.

[Download for Windows x64](https://github.com/nullvamp/VampHunt/releases/latest) · [Release notes](CHANGELOG.md)

Extract the Windows ZIP into a writable folder and run `VampHunt.exe`.
Keep `vamparser.exe` and the `rules` folder beside it. The standalone EXE
on the release page is for updating an existing installation.

## Working on a case

1. Create a case, open a saved case folder or import a `.vhcase` backup.
2. In **Evidence**, select a collected folder and choose **Import and discover**.
   VampHunt copies the files into the case, records SHA-256 hashes and looks
   for supported artifacts. You can use collections from different tools.
3. In **Parser jobs**, run one parser or the whole batch. You can cancel a
   job or review a failed job here.
4. Use **Event explorer** to filter records and inspect the original parser
   output. Open **Connections** to see how the records relate to each other.
5. To run detection rules, open **Rule matches** and select **Analyze evidence**.
   Review the source of each match before recording a finding.
6. In **Report**, link findings to supporting records. Choose which results
   to include, then build an HTML report or export a timeline CSV.
   **Generated reports** lets you open, locate or delete saved reports.

The source collection is read only. VampHunt writes parser output, events,
findings, reports and audit records inside the case folder.

### Case flow

The highlighted card shows the open view. Checkmarks show completed work.
Opening a different view never advances the workflow or starts a scan.

- **Evidence** opens after creating or opening a case. Discovery must find a
  readable evidence file before **Parser jobs** opens.
- **Connections** opens after one successful individual job or a fully
  successful batch. Failed, cancelled and incomplete batches do not count.
  A retry keeps progress from earlier successful runs on the same evidence.
- **Report** opens when the investigation database contains a relationship
  between a user and a host or between a process and a path. Generating an
  HTML investigation report completes the final step. CSV exports are separate.

Reopening uses the saved inventory, parser history, relationship count and
report files. The raw evidence can be offline while you review saved work.
Opening a case never starts discovery, parsing or a rule scan. New discoveries
save the artifact list in `AUDIT/evidence-inventory.json` using relative paths
so the list travels with a case backup. For older cases, VampHunt can recover
progress from import records, job history and normalized data. Use **Refresh
inventory** on Evidence if you need to rebuild an older case's artifact list.

### Reviewing large cases

**Event explorer** loads one page at a time. Filter choices load the first time
you open **Filters** and refresh after parsing. A broad text search may still
need to scan the whole database. Use **Stop search** to keep the last page, or
switch tabs to cancel the search. Neither action stops a parser.

Use **A−**, **A+** or the slider above the event table to choose a text size
from 12 to 18 px. Click the pixel value to reset to 14 px.
Choose **Compact** or **Comfortable** separately to adjust row spacing.
VampHunt remembers both settings on this device. Hover over a shortened
value to read it in full.

**Rule matches** shows 25 saved matches per page. Search and severity
filters cover the full case. Open **Inspect matched source** to see the
evidence fields and source records. Click a database name for its full
path. Use **Raw JSON** to inspect the engine output. Large records open
in parts. Choose **Analyze evidence** to start a scan. You can switch tabs
while it runs.

**Connections** shows an initial grid while a background worker arranges the
map. You can switch layouts, search for an entity or leave the tab while it
loads. Zoom in to read individual labels. **Parser jobs** shows the current
phase as the parser processes and verifies the evidence.

### HTML reports

Choose result types and severity levels under **Report → Build report**.
The selection covers all pages. Use **Unknown** to include matches without
a severity rating. Each included match carries the saved source text,
including any file paths and user names. Review the export before sharing it.

Open a match in the report to review the evidence, linked events and
original engine output. Search and severity filters only change the view.
**Print report** prints all included matches. Open the raw source first
if you want it on paper. To omit a match type or severity from the file,
change the selection in VampHunt and generate a new report.

### Timestamps

VampHunt and newly generated HTML reports show timestamps to the second in
UTC. Hover over a timestamp to see the full recorded precision. **Original
times** in the parser view and **Raw JSON** in a match show the saved values,
including their original offsets. Timeline CSV exports keep the recorded values.
Previously generated report files stay unchanged.

## Detection rules

VampHunt uses four sets of rules.

- YARA Forge Core through YARA-X for binaries, scripts, and other files.
- Hayabusa rules and SigmaHQ rules through Hayabusa for raw Windows EVTX files.
- WithSecureLabs Chainsaw rules for raw Windows artifacts, including EVTX and `$MFT`.
- 29 VampHunt rules for cross-artifact and parsed-record analysis across EVTX, Registry, Prefetch, Shimcache, Amcache, LNK, Jump Lists, MFT, USN, SRUM, and the Recycle Bin.

### Evidence OS and rule selection

Choose the folder once in **Evidence** and select **Import and discover**.
**Rule matches** uses the copy saved in the case. Hover over **Analyze evidence**
or focus it with the keyboard to see the exact folder. If the folder is missing
or you need to confirm it for an older case, **Go to Evidence** takes you back
to that step. You can still review saved matches while the files are offline.

Discovery saves an estimate of the operating system. **Check OS** reads the file
headers again without running rules or parsers. **Analyze evidence** also checks
the OS before running rules. Reopening a case never starts a scan.

Windows event logs, known registry hives, Prefetch and SRUM, Linux journals
and OS release files, and the macOS system version plist provide OS signals.
An executable alone cannot establish the host OS. An NTFS master file table
can enable Chainsaw without identifying the host.

**Auto** excludes only explicitly incompatible YARA `os` metadata after
checking YARA-X dependencies. Generic rules, private helpers, referenced rules
and compatible multi-OS rules stay eligible. Mixed or unidentified evidence,
unreadable inputs, recognized binaries from another platform and unrecognized
pack formats keep the full pack. Choose **All YARA rules** for a broad hunt,
especially for payloads in scripts and archives. OS estimates are heuristic.

Hayabusa uses compatible EVTX logs. Chainsaw selects the event log and/or MFT
rule folders. VampHunt correlations still cover parsed records across the case
and are skipped for a Linux-only or macOS-only selection without Windows
artifacts, or when the case has no parsed events. The last scan shows the
layers used and skipped. The case's `AUDIT/detection-run-*.json` files also
record the target, OS indicators and excluded rule IDs. Saved leads remain
available across scans.

### Add a local rule folder

1. In **Rule matches → Rule folders**, choose **Open rules folder**.
2. Create a folder with the source name you want analysts to see, such as
   `ELK-Yara`. Extract trusted rule files into it. Both
   `rules\ELK-Yara\sample.yar` and `rules\ELK-Yara\yara\rules\sample.yara`
   appear under **ELK-Yara**. Use separate top-level folders for separate sources.
3. **Refresh folders** lists folders. **Analyze evidence** discovers the files again
   and runs eligible rules. Check **Last scan** for skipped rules and errors.

Search for a folder name to find its matches. When copies of the same YARA
rule match the same target, one lead lists all sources. Different definitions
can share a rule ID and still produce separate leads. Saved leads keep their
source names when a collection is reopened or a rule folder is removed.

VampHunt reads standalone `.yar` and `.yara` files, compatible Windows Sigma
and Chainsaw EVTX/MFT YAML rules at medium severity or higher, and VampHunt
correlation JSON packs using supported rule kinds. YARA `include` directives
are unsupported. Leave `active`, `cache`, `vamphunt` and `.git` reserved.
Discovery skips links and junctions. Keep engine binaries in `active`.

## Updates

Select **Check for updates** to compare installed versions with GitHub.
**Auto check** runs once a day while the app is open and after a version
change. It is on by default. Turn it off for offline work. Checks use public
GitHub endpoints and never send case names, paths or evidence.

**Download** retrieves the new VampHunt executable and its detached signature.
**Restart and update** is a separate action. Finish active jobs before restarting.
The portable updater verifies the release hash and signature, keeps the previous
executable until startup is acknowledged, and reopens the case with the saved
workspace. Restarting does not start analysis. A failed executable swap or
launch restores the prior build. A hung process is never forcibly closed.

**Update all** includes installed components and the default feeds. Install
Volexity and ReversingLabs individually to opt in. Each source is staged
independently, so a failed validation leaves that source unchanged. Keep custom
folders outside `rules/active`. Add-on feeds live under `rules/active/feeds`.
The portable ZIP includes baseline engines and rules. Install the additional
feeds from **Updates** after extracting it.

- **YARA Forge Core** supplies the baseline. **Elastic Security** and the
  **Signature Base** exploit subset add publisher-specific detections.
- The Signature Base Citrix and ScreenConnect checks use preserved filenames
  and directories beneath the case evidence folder. A flattened export loses
  this context. General content checks still run. Other unsupported external
  variables can prevent a new rule from being installed.
- Expand **CISA KEV** to review recent entries and search explicit CVE references
  in local rule files. A KEV badge on a saved match indicates a known exploited
  CVE in the rule ID or title. References can include comments and do not
  prove that a rule works or that a host was exploited.
- Hayabusa uses its compatible Sigma collection for event scans. Sigma Core
  is tracked separately as a reference pack.

### Vamparser setup

Open **Updates → Evidence parser** to manage `vamparser.exe` beside
`VampHunt.exe`. **Restore** or **Repair** installs the embedded copy offline.
**Update all** also restores a missing or unverified parser. **Choose local EXE**
copies a matching build and leaves your original file in place. **Download from
GitHub** requests the matching public Vamparser release asset. If GitHub returns
404, VampHunt installs the bundled copy and tells you. Verification failures
stop the installation.

VampHunt checks the approved SHA-256 before installation and again before a job.
After installation, return to your case to parse without restarting. The parser
location is shared across cases in the same portable installation.

## Case management

Each new case is created as a separate folder containing `EVIDENCE`, `OUTPUT`,
`PROCESSED`, `DATABASE`, `REPORTS`, and `AUDIT`. Recent cases can be reopened
without finding `case.json` manually, while moved cases can still be selected
through **Open case folder**.

Deleting a recent case requires confirmation and permanently removes the whole
case folder. Before deletion, the backend verifies the requested case ID, its
`case.json` record, the folder name, and the expected VampHunt directories.
The recent-case entry is removed only after filesystem deletion succeeds. Create
a `.vhcase` backup first if the investigation may be needed again.

## Case backups

A `.vhcase` file contains the complete case directory, including copied evidence,
parser output, the investigation database, findings, reports, and audit records.
Every archived file is recorded in a SHA-256 manifest. Import verifies the manifest
before the case is moved into the selected cases directory. Unsafe paths, links,
duplicate entries, missing files, and altered files are rejected.

Keep an independent copy of irreplaceable source evidence. A case backup is not a
replacement for the original acquisition or its chain-of-custody records.

## Development

VampHunt uses Tauri 2, Rust, React and TypeScript. On Windows, install Node.js,
Rust through rustup, the Visual Studio C++ desktop build tools and WebView2.

Download [Vamparser v0.1.0](https://github.com/nullvamp/Vamparser/releases/tag/v0.1.0)
and save its executable as `src-tauri/binaries/vamparser-x86_64-pc-windows-msvc.exe`.
See the [parser contract](docs/PARSER_CONTRACT.md) for the version and hash checks.

```powershell
npm ci
powershell -ExecutionPolicy Bypass -File scripts\sync-rules.ps1
npm run tauri dev
```

The sync script downloads the baseline rules and engines into `rules/active`
and records their versions and hashes in `rules/manifest.json`.

To run the tests, use a Node.js version that supports TypeScript directly.

```powershell
node --test tests/*.test.mjs
cargo test --manifest-path src-tauri/Cargo.toml --lib --locked
```

See [workflow validation](docs/WORKFLOW_VALIDATION.md) for the Windows
collection test and [release instructions](docs/RELEASING.md) for packaging.

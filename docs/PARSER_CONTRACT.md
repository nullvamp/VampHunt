# Native parser contract

VampHunt invokes the separately versioned `vamparser.exe` through a fixed subcommand allow-list. User-supplied executable names or arbitrary arguments are not accepted.

The packaged Vamparser release is pinned by SHA-256. VampHunt refuses to start a parser whose executable hash does not match the reviewed release.

The runtime path is always `vamparser.exe` beside the running `VampHunt.exe`.
The Updates tab can install the embedded recovery copy, a local EXE, or the
`vamparser.exe` asset from the pinned `nullvamp/Vamparser` GitHub release.
All three use the same verification and staged replacement. Installing a
parser never runs it or changes a case. The legacy parser path argument is
ignored.

Before building, put the reviewed executable at
`src-tauri/binaries/vamparser-x86_64-pc-windows-msvc.exe`. This file supplies
both the portable sidecar and the embedded recovery copy. When upgrading it,
keep `VERSION` in `parsers.rs`, `APPROVED_VAMPARSER_SHA256` in `jobs.rs` and
the public release asset in sync.

This source tree uses [Vamparser](https://github.com/nullvamp/Vamparser) 0.24.0.
The approved parser SHA-256 is `a567c49ce8a1e96944bbdcdc016615e2a4b2f6c94037dc3c5f357551e1cae622`.
After a successful restart, VampHunt upgrades a recognized older parser
from its embedded copy. It checks the existing bytes again before replacement.
Other builds stay in place until the user chooses how to replace them.

Current command shape:

```text
vamparser.exe --json <artifact> <input> --output <database>
```

Supported artifact commands are obtained from the parser capability registry. Inputs must resolve inside a registered evidence source. Outputs must resolve inside the active case's `PROCESSED` directory.

Before execution, VampHunt records:

- Case identifier
- Parser executable version and SHA-256
- Source path, size and SHA-256
- Requested parser command
- Output destination
- Start time in UTC

After execution, it records the process exit code, completion time, output hash, parsed-record count, skipped-record count, warnings, and errors.

On success, Vamparser emits one JSON record on standard output:

```json
{"type":"complete","parser":"mft","parsed":139560,"output":"mft.db"}
```

Errors are returned through the process exit code and standard error. Future
protocol versions may add progress and warning records without changing the
completion record.

SQLite artifact tables preserve complete parser-specific fields. VampHunt separately normalizes relevant records into its common event and entity schema.

Normalization never replaces the parser database. Every common event retains the parser name, source database, source table, and original row identifier so the analyst can return to the producing record.

VampHunt also records the SQLite row address for supported Vamparser tables. Source inspection opens only databases beneath the active case's `PROCESSED` directory, uses a fixed table allow-list, and opens the database read-only.

## Mac Trash activity in 0.3.20

The review reads the case indexes on demand. Existing Mac file, audit and FSEvents records can be checked when reopening a case. No source timestamps, previous reports or saved leads are rewritten. A new report includes the review and a separate preview of successful Trash audit operations, even when Finder records are absent.

The first audit pathname gives rename direction. The second is the destination. The review requires a successful result, a valid audit time and a unique match in the same collection. It compares both Finder paths when available. A removal following a move must have the same valid file ID and a later timestamp. The review declines to reconstruct a sequence when file IDs disagree, a captured file conflicts with a removal, or more than 32 relevant operations share a path. Spotlight dates and file modification times never supply a deletion time.

Two journal rename records can support an estimated move when the original path and Trash path share a file ID and dated audit operations on that ID bound the move. Alternatively, a new Trash job can compare two extracted snapshots imported together under `Snapshots/YYYYMMDDTHHMMSSZ`. The import audit must contain both paths, with the same unique, nonempty SHA-256 content in the respective exports. The current Trash file must match the job manifest. Duplicate content, missing paths, ambiguous local times and import manifests over 128 MiB are skipped. Snapshot labels are supplied by the collector. A time range is an estimate and a copy remains possible.

## Mac file activity in 0.3.19

`macos-files` reads one supported property list, recent items archive, Spotlight store or collected Trash directory. The job manifest includes the matching dbStr header, offsets and data files for maps 1, 2, 4 and 5 when present. A store is limited to 512 MiB, with 768 MiB for the store and maps together. Damaged metadata and missing maps produce a coverage warning when the remaining records can be read. Check the time source before interpreting a Spotlight event. An index update is distinct from file use.

Links use exact paths within the same collection. User records must agree on the account. A volume index has no implied account. The Explorer leaves competing candidates separate. Inferred paths under a trashed folder and metadata without a file cannot trigger the recent-item Trash rule. The full-text index and journal files are outside the parser's scope. Existing cases remain readable without running new jobs.

## Mac networks and external devices in 0.3.18

The `macos-network` command accepts a Wi-Fi or interface property list, a DHCP lease, netusage.sqlite or a System Profiler JSON export. Keep each host in its own directory. Standalone exports remain scoped to the file. Discovery checks for SPUSBDataType, SPUSBHostDataType or SPStorageDataType in the first 512 bytes of JSON. Use a focused export if a larger report starts with unrelated sections.

Each `macos_network` row has a source path and record locator. Unified Logs and FSEvents use an optional table with the same columns. Its unique `activity_row` refers to the original event. Opening a case does not create new jobs. Previous parser databases remain readable.

A Wi-Fi join and DHCP lease must match in both directions within 120 seconds, share the same collection and exact SSID bytes, and have a usable address. Rule VH-MAC-016 additionally requires explicit open security. VH-MAC-017 checks mounted USB volumes. Matching USB and storage inventory entries share the same volume UUID, disk name and mount point in one report. VH-MAC-018 checks for at least 1 GiB sent by a named process in one counter. All three leads are low severity. Disk Arbitration messages alone cannot determine the connection type.

## Mac Terminal and remote access in 0.3.17

`macos-access` reads one extracted file per job. Supported Unified Log messages use the original `macos_activity` row. The optional `macos_access` table adds the result and account to these events. An effective user ID such as the daemon's root UID is distinct from the account named by an authentication message. Loose exports keep their own identity.

The case index omits full saved commands. Event explorer reads them from the original parser database on demand. The new report section summarizes up to 25 entries per category. File, account and remote host links include the collection path. A public key link requires a unique match on the recorded SHA-256 fingerprint and account. A saved sudo command requires an explicit target program path and a matching sudo message within five seconds. A link provides context and cannot establish which copy of the history is original.

The four checks run with the existing **Analyze evidence** action.

- `VH-MAC-012` looks for at least three distinct failure times in the ten minutes preceding successful SSH or Screen Sharing authentication. The Mac, account, address and service must agree. A prior success resets the count. Undated messages and attempts explicitly marked as an invalid user do not count.
- `VH-MAC-013` reviews broad NOPASSWD entries for all hosts and commands. A saved entry alone cannot establish effective privileges.
- `VH-MAC-014` checks for a shell startup reference to a temporary directory.
- `VH-MAC-015` identifies successful inbound SSH authentication as root.

## Mac installations and permissions in 0.3.16

`macos-apps` reads a supported file or a collected var/db/receipts directory. Selecting one package receipt also copies its same-name .bom or .plist companion if present. The job manifest includes both. The parser returns `macos_apps` and `app_issues`. The optional `macos_security_log` table from `macos-unified` describes the original log event without creating a second event. Existing cases do not need conversion.

The case indexes package identifiers separately from the original history row. Receipt and history times must agree within an hour. The writing-receipt message must be within ten minutes of the receipt. An installer result and extracted package must be in the same session and source file within an hour. A matching completed download must end at most 24 hours before extraction at that exact path. Ambiguous matches stay separate.

A bundle identifier must resolve to a unique applicable bundle in the collection before it supplies an executable path. A path-based permission can supply it directly. A process link uses the first matching process log at that path in the same collection and account when known, at or after a linked receipt. This only shows activity at the path. A standalone log export has its own identity.

The manual scan checks for an XProtect diagnostic signature (`VH-MAC-009`), a saved Gatekeeper rejection (`VH-MAC-010`) and an allowed sensitive permission with a matching startup executable (`VH-MAC-011`). Denials, limited or unknown permissions, numeric assessment codes and routine scan status messages do not trigger these rules.

## Browser evidence in 0.3.15

Vamparser 0.19.0 adds `browser_capture`, `browser_context` and `browser_issues` to supported jobs. The case stores comparison keys in `web_sources` and `web_activity`. Older cases open without running the parser again. To add new evidence, parse the relevant sources. Running rules remains a separate action.

The collector groups Chromium cache and storage files and Biome stream files by directory. It keeps the file manifest and original record references. Recovered records identify an earlier SQLite view. Inferred domains, Safari removal markers and recovered visits remain separate from current history. Cookie values, cache bodies and local storage contents stay out of the metadata tables.

For comparison, extract one host per parent directory. Put the current home tree directly below the parent or under Live. Put older trees below Snapshots, Backups, Time Machine or ShadowCopies with one dated directory per copy. Older Backups.backupdb layouts use the machine and volume together. A match needs a known account, matching group and relative path, record type and locator, time, URL, destination and device information. Each source remains inspectable. A missing match does not identify a deletion.

For downloads and quarantine events, site activity must match the domain, captured root and known account within five minutes. The review accepts a unique matching cookie, cache record or local Biome web event per category. Explicit host fields in matching native DNS or network records can also support the domain. A redacted hostname, a conflicting device or several candidates prevent that link. When more than 64 browser and Biome candidates qualify, the review skips those links and explains why. The DNS and network checks run independently. Chrome sync fields, Biome folder paths and device identifiers help distinguish remote activity. An unresolved source remains visible for review.

The report lists up to 50 supporting records, with recovered records first, and up to 20 warnings. Event explorer keeps every normalized source row. The report still requires a selected finding or rule match.

## Mac browser and app activity in 0.3.14

`macos-web` reads one Safari history database or downloads plist, Chromium History, Firefox places.sqlite, Launch Services QuarantineEventsV2 or KnowledgeC database. Keep profiles under the original Library directory. SQLite jobs include available WAL and rollback journals in the input manifest. The parser opens a disposable copy. An existing case needs a new parser job only for sources the analyst wants to add.

The parser's `macos_web` rows retain their original locator. Event explorer prefers the recorded start, otherwise the finish, then the destination annotation time. If none exists the event is undated. The case keeps a smaller index of download, quarantine and app records. It matches the exact data URL against the download URL or a redirect within five minutes of a start or finish. Each side must have exactly one candidate in the same captured root and known account. The origin page alone cannot qualify.

A separate check looks for a process in Unified Logs under the same account and capture during the 24 hours following a recorded completion. It requires the exact destination or a file directly under the downloaded app's Contents/MacOS directory. A conflicting download to the same path can suppress this link. It does not compare file hashes or establish who launched a program. KnowledgeC usage and focus records stay separate, including the source device ID if present.

## Mac launch evidence in 0.3.13

New unified log jobs write `macos_launchd` alongside `macos_activity`. The case database maps the launch records to their existing event IDs. Startup review compares an exact label and domain with the configured executable and child PID. A per-user agent requires a unique account mapping. Only native records in the same extracted collection can confirm a match. A separate archive or export keeps its own identity.

The two-second window allows a child to log before the launch manager reports success. Both records need reliable timestamps from matching boot clocks. Conflicting clock checks, estimated times, shared interpreters and proxy records cannot confirm execution. A review examines up to 64 candidate launch messages, prioritizing successful spawns and recent times. It withholds confirmation for a candidate if more than 2,048 process records fall inside its window. The review describes one observed instance. Several messages can refer to the same launch.

An older investigation opens without automatic work. Its existing process paths remain available for comparison. To add the new launch details, process the original native log collection with Vamparser 0.17.1. Existing reports are unchanged.

## Mac startup in 0.3.12

`macos-startup` accepts a launch agent or daemon directory, a launch override directory, or an individual startup file. The input manifest for a folder includes the immediate supported files, including malformed ones. The parser writes `macos_startup` and `startup_files`. The case index retains source rows and leaves process and UTC empty. Login window hooks remain in `macos_records` with the other login window settings.

The review checks for an exact job file and program in the corresponding background task type. A daemon uses the system override. A per-user agent needs a unique name and UID mapping in the same collection. The review checks journal paths and full executable paths in native Unified Logs. Standalone log exports and separate archives retain independent scopes. The launch cause remains unknown. Rule checks run on request.

## Mac recovery in 0.3.11

VampHunt supplies a bounded collection root for native logs. The job audit records matching clock paths, boot IDs and SHA-256 hashes separately from the input manifest. Vamparser keeps the original trace record and records a second trace when it supplies missing data. Estimates never populate `timestamp_utc`. A dated export must agree on collection, boot UUID, clock ticks, thread and available process ID. Conflicts are shown for review.

The case indexes file operations from OpenBSM and explicit file-change messages from raw Unified Logs. Only a successful matching operation is eligible. A unique file ID match or a matching process and compatible log action within two seconds can corroborate a path and operation. A session link requires matching audit UID and session ID with a successful login and no intervening recorded logout. Extracted file dates come from import audit records. No path read from a journal is opened on the examiner's computer.

## Mac activity in 0.3.10

`macos-unified` groups a collected `var/db` tree or a `.logarchive` directory into a job with its supported traces, clock data and strings. A loose trace or a recognized JSON export runs separately. `macos-fsevents` reads a `.fseventsd` folder or an individual journal. Directory jobs hash the relative paths and contents of the selected inputs in a manifest. The case copy keeps the original archive or journal directory name when imported directly.

`macos_activity` rows link to source files and entry numbers or expanded offsets. `macos_activity_files` supplies coverage, warning, missing time and unresolved message counts. Only raw collections share host and account context with the Mac system and account parsers. An archive or export has its own scope. Keep the original source path and the local row ID when following a lead.

Native times require clock data for the matching boot. Export times require an explicit offset. A filesystem journal sequence number gives order within the journal and never supplies a UTC timestamp.

## Mac evidence in 0.3.9

The commands `macos-system`, `macos-accounts` and `macos-logins` write `macos_records`. Each row retains the source path and a property reference or record offset. The original timestamp and UTC representation are separate. The case database indexes these rows by collection, local directory UUID, account and audit UID. A later job can resolve an earlier group or audit record. A conflicting name clears the inferred user.

The collection key is the directory above the known path. On a split volume, System/Volumes/Data and the system volume under the same root share a key. Keep each captured Mac under a separate root. The index does not associate different collections on the strength of a shared UID, account name or host name.

## Container recovery in 0.3.8

Each recovery-aware parser preserves source positions. `linux_container_recovery` and `linux_log_recovery` supply counts for the report. An undated log record keeps a null UTC field. CRI source rows can include `assembled_message` and `source_lines` on the final record. The original final fragment stays in `message`. Saved Docker local files use a frame number and expanded byte offset.

VampHunt compares exact IDs across four kinds of evidence in `container_sources`. The kinds are settings, process groups, logs and structured journal metadata. A native journal entry stays a single event. Journalctl JSON exports use the separate `linux_journal_containers` table. A metadata object without a usable ID remains inspectable and cannot trigger a container rule.

A Kubernetes log without a full ID can show a suggested ID only when a second path in the same collection has the same namespace, pod, container and digest of all parsed lines, including their original timestamps. The group must contain one distinct pod UID and one distinct full ID. Matching copies are a single kind of evidence. The suggestion is calculated on inspection. Conflicting copies remove it, and it is never used for detection or written into the source. Mixed host assessments prevent cross-file identification.

## Containers and startup files in 0.3.7

| Job | Input and rows |
| --- | --- |
| `linux-container` | Each Docker configuration or inspect export has its own hash. The parser writes `linux_containers` and `linux_mounts` with the full container ID and JSON record number. The creation time belongs to the container record. Host settings and mounts stay undated. |
| `linux-container-log` | Each Docker JSON or Kubernetes CRI log has its own job. A `linux_container_logs` row holds the original timestamp and message, stream and source line. The timeline uses UTC. The summary includes up to 320 message characters. |
| `linux-processes` | The process manifest now includes saved cgroup files. The optional `linux_cgroups` table links each recognized membership to a verified process in the same snapshot. Earlier process databases remain readable. |
| `linux-persistence` | `linux_persistence` holds loader preload entries, literal XDG startup programs, module settings or a module snapshot. A preload line may supply multiple rows. |

The manual scan checks privileged Docker settings (VH-LNX-017), Docker socket mounts (018), writable root mounts (019), preload libraries (020) and desktop programs (021) in configured temporary paths. Hidden or GNOME-disabled entries are excluded from 021. For 017, up to 25 matching Docker memberships can add process and cgroup references to the lead. The full container ID and captured host root must agree. Mixed host assessments and conflicting privilege flags prevent that extra link. The process data alone cannot establish that the program used a privilege.

## Linux sessions, processes and access in 0.3.6

| Job | Input and rows |
| --- | --- |
| `linux-sessions` | One wtmp, utmp, btmp or lastlog file. `linux_sessions` uses the byte offset in the expanded file as its SQLite row ID. Zero is valid. The matched login offset and original account, address and host remain available on an end record. |
| `linux-processes` | One captured `proc` folder. The job hashes the selected PID files, saved descriptor targets and network tables in its input manifest. `linux_processes` is keyed by PID. Each `linux_sockets` row points to a process, a saved descriptor and a single matching socket table row in that folder. The normal network job still includes endpoints without a known holder. |
| `linux-access` | One key list, sudo policy or startup file. `linux_access` uses a separate SQLite row ID because several commands can share a line. Arguments, public key blobs and option values are excluded. |

The host assessment can use multiple consistent binary login records to determine byte order. Ambiguous lastlog timestamps stay empty unless the available evidence resolves them. Parent links require a captured parent in the same folder. A parent whose recorded start ticks are later than the child's is excluded.

The manual rule scan adds the following checks. Each lead keeps its source records for the HTML report.

- VH-LNX-012 looks for three distinct failed login times in the ten minutes before a recorded session. It requires matching account, remote IP and log folder. Overlapping copies of a failure cannot raise the count. Each success ends that sequence.
- VH-LNX-013 flags an SSH public key in the root profile. VH-LNX-014 checks explicit `NOPASSWD: ALL` grants for root or all run-as users.
- VH-LNX-015 checks direct shell startup references under configured temporary directories. VH-LNX-016 links the process and socket records when the saved executable path is in one of those directories.

## Linux host checks in 0.3.5

Discovery sends the selected inventory to the verified parser with `linux-context --inventory-stdin`. The parser groups files by their host directory and reports clock and socket byte order separately. Discovery saves the assessment for each host under `AUDIT/linux-context-<sha256>.json`. A job verifies its saved context and passes it to the parser over standard input. The audit record ties the job to that snapshot. Reports use the summary and count of additional UTC timestamps stored by source database in `linux_context`. The digest covers the saved assessment. Individual parser jobs record their input and output hashes separately.

`linux_auth`, `linux_packages`, `linux_network` and `linux_files` retain the original times and record the basis of each conversion in `time_basis`. Explicit offsets take priority. Recovering a missing year requires an unambiguous dated match supported by at least three distinct event times on the same host and day. A numeric offset alone applies only between the first and last matching times. A named zone uses its historical rules. Ambiguous local times remain unresolved.

Socket rows include `byte_order` and `address_interpretations`. If the two interpretations differ and byte order is unresolved, the corresponding address is null. Older tables remain readable. Opening a saved case does not refresh the inventory or run parser or detection jobs.

## Linux packages, networking and desktop files in 0.3.4

Each job takes one file. The source table uses the parser name with an underscore in place of the hyphen. The SQLite row ID identifies a single observation. Several observations can share a source line.

- `linux-packages` reads dpkg, APT history, DNF RPM, Yum and pacman logs. VH-LNX-009 checks removal and purge entries for listed logging packages. It excludes incomplete and failed APT transactions.
- `linux-network` reads UFW logs, `etc/hosts`, `etc/resolv.conf` and collected `proc/net/{tcp,tcp6,udp,udp6}` tables. For sockets the source is local and the destination is the peer. VH-LNX-010 checks wildcard TCP listeners on configured ports. It makes no inference about firewall access.
- `linux-files` reads local file references from `recently-used.xbel` and original paths from `.trashinfo`. VH-LNX-011 checks absolute Trash paths under configured directories. Parent traversal and recent-file references are excluded.
- `linux-audit` identifies successful system calls with CREATE, DELETE or both path roles. Review the grouped PATH records to distinguish a rename from other changes.

The three new commands write to a temporary database beside the requested output. Only completed transactions are published. Existing databases are never overwritten.

## Linux logs in 0.3.3

`linux-journal` recognizes the systemd file signature. Each `linux_journal` row uses its entry number as the primary key. Keep enough temporary space for a copy of each journal being parsed. On read failure the parser attempts to rebuild the index in a temporary copy. The case stores recovery notes for reports and marks recovered records in the timeline. If no complete entries can be salvaged from a damaged journal, the job fails. The SSH retry rule groups attempts within the same journal, machine and boot. VH-LNX-007 selects priorities 0 through 2.

`linux-audit` accepts audit.log and plain or gzip rotations. The app hashes each recognized sibling and passes those exact files with repeated `--rotation` arguments. The `linux_audit` primary key combines the file index and first line. Each event keeps the filename and line number of every contributing record. A join requires the same node, original timestamp and serial within one folder. Older single-file tables remain readable. VH-LNX-008 requires EXECVE, a successful SYSCALL and a matching executable path. Job history, source inspection and reports use the existing case database. Neither parser starts a scan.

## Linux activity in 0.3.1

The `linux-history`, `linux-cron` and `linux-unit` jobs produce `linux_activity` rows keyed by the first source line. Discovery keeps a separate job per file. User spool directories include `var/spool/cron`, `var/spool/cron/crontabs` and `var/cron/tabs`. Systemd drop-ins must be in a `.service.d` or `.timer.d` directory. A standalone unit needs a recognizable section near the start.

Connections link each collected file to observed programs or timer targets. The case database keeps summaries and source references. Full command text stays in the parser row. Rules VH-LNX-004 through VH-LNX-006 require a complete entry with a matching literal program path. None of these rules establishes execution.

## Linux in 0.3.0

Each file runs as a separate job. `linux-system` writes `linux_system` rows for the release, hostname, accounts or groups. `linux-auth` writes `linux_auth` rows for selected SSH and sudo decisions. Both use the source line as the row identifier. In a compressed file the line refers to the decompressed text. The audit hash covers the original bytes.

The authentication job accepts plain text or gzip. JSON input uses one journal entry per line. The original time stays visible when a UTC conversion is unavailable. The account and group jobs omit password fields. The sudo parser omits command arguments. An unrecognized line is skipped and contributes to the job warning.

## File history in 0.2.12

The MFT and USN jobs set `--volume` from a single-letter folder or supply an empty label. A journal job looks for one regular `$MFT` or `MFT` file with a FILE header beside the stream or at its volume root through `$Extend\$UsnJrnl`. Both inputs appear in the audit manifest when paired. Separate each host, volume and acquisition before importing.

`mft_records` uses the Standard Information dates. `mft_file_names` preserves each name and its own dates. `mft_data_attributes` stores sizes and stream names. Additional names and named streams are undated observations. For V2 events, `journal_paths` stores the reconstructed path or the reason reconstruction stopped. Older databases still open without these tables.

For `Zone.Identifier`, join `mft_zone_identifiers.stream_rowid` to `mft_data_attributes.rowid` in the same parser database. Resident streams come from the record. For a disk import, the runner passes its own extraction log with `--zone-manifest`. A nonresident stream must match the same volume, record, attribute, byte count and SHA-256. The parser keeps the relative path and digest of a verified copy. Unresolved streams stay marked as nonresident. The parser never opens the recorded URLs.

## Windows inputs added in 0.2.11

| Job | Output table | What to check |
| --- | --- | --- |
| `windows-search` | `search_items`, `search_gathered` | Indexed paths, titles, owners and gather times. The explorer skips duplicate gatherer entries. ESE transaction logs are not replayed. |
| `timeline` | `timeline_activity` | Activity, pending changes, removed entries, opens, usage and clipboard history. The source row can contain clipboard text. |
| `pca` | `pca_records` | Last launch and general compatibility logs, each with the original line number. |
| `wer` | `wer_reports` | Application errors, event times, signatures and loaded modules. |
| `srum` | `srum_records` | Network and application usage, connection times and account identifiers. Original table and record number are preserved. |
| `registry` | `registry_history` | File Explorer search terms and compatibility settings. Queries stay undated. |
| `evtx` | `evtx_activity`, `evtx_events` | Process creation from Security 4688 and Sysmon 1, clipboard changes from Sysmon 24. |

The first four jobs take one file each. Adjacent SQLite write-ahead logs are included in the input manifest. Parser jobs show decoding warnings, with details in `activity_problems`.

VH-WIN-007 flags a launch from a download, temporary or public directory. VH-SRUM-001 checks the directory and filename against supporting records. Where SRUM uses a device path and a launch uses a drive letter, verify the volume mapping before treating the paths as identical. Neither rule starts automatically.

## Windows inputs added in 0.2.10

| Job | Output table | Behavior |
| --- | --- | --- |
| `wmi` | `wmi_subscriptions` | One job per OBJECTS.DATA. The manifest includes INDEX.BTR and the available MAPPING1.MAP through MAPPING3.MAP files. An incomplete set stays visible with parsing disabled. Inspect the instance times, query and action in the source. |
| `ntfs-log` | `ntfs_log_records` | Recognizes RSTR and CHKD in an extracted $LogFile, LogFile or $LogFile.bin. Keeps LSNs as text and preserves the source offset, redo and undo metadata. The reader accepts up to 256 MiB. |
| `registry` | `registry_networks`, `registry_signatures` | Links profiles to signatures by GUID within the same hive. Keeps NetworkList times local. |
| `browser-history` | `browser_items`, `browser_downloads` | Keyword searches have no inferred visit time. Firefox bookmarks use their added date. A Firefox download shows its recorded end time if available. |
| `evtx` | `evtx_activity` | Supplements the original EVTX record by relative source path and record ID. Explorers and rule matches still point to the original `evtx_events` row. |

VH-WIN-005 identifies subscriptions for command or script consumers. VH-WIN-006 pairs a type 10 [successful logon](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) with a [privilege assignment](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4672). The two Security records must share a file, host, account SID and logon ID, within 60 seconds in either order. Neither rule runs until the analyst chooses to scan.

Older EVTX output stays readable. Only new successful logon events with a target account generate `logged_on` links. Old case data is left in place when reopened. Previous rule matches and supporting links survive a change to the built-in rule pack.

## Windows inputs added in 0.2.9

| Job | Output table | Review in VampHunt |
| --- | --- | --- |
| `registry` | `registry_history` | RecentDocs, Open/Save, LastVisited, ShellBags and Remote Desktop client entries. Rank is local to each list. Unresolved paths can be partial. Key writes stay in the source record. |
| `registry` | `registry_services` | Service and driver configuration, including startup mode and the control set. VH-RVH-005 links the original ImagePath value and its service record when both are available. |
| `registry` | `registry_usb` | One row per device instance plus individual records for available install, first install, last arrival and last removal times. Only the recorded device dates enter the timeline. |
| `registry`, `amcache`, `shimcache-hive` | `registry_recovery` | Recovery result for the hive. The input manifest includes the adjacent `.LOG1` and `.LOG2` files when present. The jobs use the same in-memory recovery routine. |
| `defender-history` | `defender_history` | DetectionHistory v1 metadata, one row per recognized resource or one metadata row if none is available. VH-WIN-004 links the detection to the source. The timeline uses tracking start when available. |

The `saved_rdp_target` relationship links the profile to a destination. Neither the username hint nor the saved destination counts as a logon. The `profile_references` relationship links a profile to a file or folder in its history. Older Registry databases remain readable without the additional tables.

## Windows inputs added in 0.2.8

| Job | Discovery | Results and time handling |
| --- | --- | --- |
| `browser-history` | SQLite `History` and `places.sqlite` files, one job per file | `browser_visits` stores the recorded visit. `browser_downloads` stores Chromium download attempts, state and byte counts. Missing times stay empty. |
| `powershell-history` | `ConsoleHost_history.txt` or a host history file in a PSReadLine folder | `powershell_history` preserves the line range and command without adding a timestamp. |
| `scheduled-tasks` | Task Scheduler XML namespace and Task element in the first 512 bytes | `scheduled_tasks` stores one row per action. Only registration dates with a UTC offset populate the timeline. |
| `registry` | Existing Registry hive job | `registry_activity` adds UserAssist, BAM and DAM records alongside the original values. |
| `usn` | Existing journal job | `journal_events` holds V2 and V3 changes. `journal_extents` holds V4 byte ranges without a time or filename. |

Browser manifests cover the database and adjacent WAL or rollback journal used by the parser. Recycle Bin manifests include available paired content files. The audit records the pinned parser version and hash. Directory EVTX and Prefetch jobs retain relative paths. Renamed logs, shortcuts and Prefetch files identified by their signatures run individually.

The `profile_contains` relationship links a profile name inferred from the collected path to its history file. It carries no assertion about who was logged on. The absence of supplemental tables in older results is supported.

The built-in rules VH-WIN-001 through VH-WIN-003 link each lead to the task action, history line or download record that produced it. The application recognizes unchanged 0.2.7, 0.2.8 and 0.2.9 stock rule files after an EXE-only update. An edited rule file takes precedence. Scanning remains a separate analyst action.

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
2. In **Evidence**, select a folder or disk image and choose **Import and discover**.
   VampHunt copies the files into the case, records SHA-256 hashes and looks
   for supported artifacts. You can use collections from different tools.
3. Choose **Parse discovered** in Evidence to process the batch. Open
   **Parser jobs** to check progress, stop a job or retry failed inputs.
   Expand a parser name to see each attempt and its event count.
4. Use **Event explorer** to filter records and inspect the original parser
   output. Open **Connections** to see how the records relate to each other.
5. To run detection rules, open **Rule matches** and select **Analyze evidence**.
   Review the source of each match before recording a finding.
6. In **Report**, link findings to supporting records. Choose which results
   to include, then build an HTML report or export a timeline CSV.
   **Generated reports** lets you open, locate or delete saved reports.

The source collection is read only. VampHunt writes parser output, events,
findings, reports and audit records inside the case folder.

Use the button beside the VampHunt name to collapse the sidebar. Hover
over an icon for its name and status. Select the button below the logo
to expand the sidebar again.

When you reopen the same case on this device, VampHunt checks the saved
inventory, parser results and reports before restoring your last tab. The
local profile can retain searches, graph positions, image locations, event
selections and unfinished findings and scripts. Save important work in the
case before moving to another PC. Drafts stay outside case backups.

### Disk images

In **Evidence**, choose **Disk image** or paste the full path to a file.
Keep the complete disk set together. Choose the file for the point in time
you want to investigate.

| Disk type | Which file to open |
| --- | --- |
| VMware | The standalone `.vmdk` or the descriptor for a split disk or snapshot. Leave its extents and parent disks in place. |
| Hyper-V | The `.vhd` or `.vhdx` disk, or its `.avhd` or `.avhdx` checkpoint. |
| EnCase physical image | The first `.E01` or `.Ex01` segment. Keep the remaining segments in the same folder. |
| Raw | The `.dd`, `.raw` or `.img` file. |

VampHunt checks parent identifiers and disk sizes before combining layers.
If a snapshot refers to an old host path, place its matching parent beside
the snapshot under its original filename. VampHunt reads local copies only.
During import, VampHunt checks an EnCase image against any stored acquisition
hashes and reports sectors the acquisition tool couldn't read.

It checks single volumes, primary MBR partitions and GPT partitions for
NTFS, FAT12/16/32, exFAT, ext, HFS+ and unencrypted APFS filesystems.
APFS volumes can share a container. VampHunt counts its free space once.
An encrypted APFS volume needs an unlocked copy for file access.

#### Image explorer

Choose **Browse image** in Evidence to open the selected disk, or go to
**Tools → Image explorer** to inspect another disk without changing the
case evidence. Select a volume, open a folder and click a file. Use the
folder names above the list to go back. The filter searches the whole
current folder, including entries on other pages.

- Use the arrows to go back or forward. Right-click a row to copy the
  full image path or open its folder in **Script Lab**.
- In **Hex**, drag across bytes or Shift-click the end of a range, then
  choose **Copy hex**. In **Text**, change the encoding if needed.
- Drag the line above the preview to resize it. VampHunt remembers the
  height on this device. Double-click the line to reset it. With the
  divider focused, use the arrow keys to resize or Enter to reset.
- **Search disk** finds up to 250 matching names across volumes. Narrow
  the query for more specific results. Bookmark a file to return
  to it on this device. Bookmarks stay outside case backups.
- **Save a copy** exports the selected file or NTFS stream and calculates
  SHA-256. Choose a new filename. Existing files are never overwritten.
- Small PNG, JPEG and BMP files have an image preview.
- **Text** and **Hex** show up to 4,096 bytes at a time. Enter a byte offset
  in decimal or hexadecimal (for example, `0x200`) to jump within the file.
- **Calculate SHA-256** reads the entire selected file. You can copy the hash.
- **Deleted** shows deleted names that remain in this folder. VampHunt checks
  the allocation map before reading a deleted file. Treat any recovered data
  as a candidate. A reused record or block can leave only a name.
- **Volume hex** reads bytes relative to the start of the selected volume.
  The details pane also shows the absolute disk offset. If partition
  boundaries cannot be trusted, the whole disk opens in hex with a warning.

Browsing opens the original files read-only. It does not extract evidence,
verify the entire disk, run parsers or start scans. Close the image or leave
the explorer to release the source files. If you reopen a case without the
original disk, saved results and extracted files remain available. Use
**Change image** or **Browse** to inspect a relocated copy. The saved
evidence source stays unchanged.

#### Import and recovery

**Import and discover** hashes every source file and extracts readable files
under `EVIDENCE/Disk-…/Volume-…`. The originals stay where you selected them.
Back up the original disk set separately. Allow space for the expanded
files and at least 1 GiB of free space on the case drive. **Stop import**
discards the unfinished extraction.

**Compact import** saves the files VampHunt recognizes as parser inputs,
their companion files and NTFS streams. The other live files stay on the
disk. Keep the original set available at its recorded location. In **Rule
matches**, select **Also scan** before clicking **Analyze evidence** to
include those files in a YARA-X scan. VampHunt checks the source hashes
and removes temporary copies after each batch. Recovery options still
use case storage.

NTFS compressed files are read as decompressed content. Named streams
are stored separately under `Streams`. The audit records link them to
their original file and stream name.

**Recover deleted files** is on by default. It checks deleted entries against
the filesystem's allocation map. A deleted name with missing or reused data
stays in the audit log. Files saved under `Recovered` are candidates. FAT can
lose the first letter of a name and the original order of the file's blocks.

During recovery, **deleted records checked** includes names whose contents
are gone. The saved file count can stay the same while this number grows.
Expand the image in **Evidence** to see recovered files, records with
metadata only and any warnings for each volume.

Choose **Include unallocated space** to save free blocks for YARA and look
for contiguous PNG, JPEG, GIF, BMP, WebP, WAV, AVI, PDF, ZIP and SQLite
files by signature. For fragmented files, recovery uses surviving filesystem
records to trace the blocks. VampHunt does not guess the order of unrelated
fragments. APFS recovery uses free space and live records. Allow room
for the expanded virtual disk and recovered copies. This option starts off
for each new image. The extra folders appear beside the live volume folders.

- `Unallocated` contains raw blocks. A match here can be a fragment.
- `Carved` contains files identified by their contents. The filename gives
  the starting byte offset within the volume in hexadecimal.

The same data can appear in more than one folder. Compare offsets before
counting matches as separate findings. Importing does not start a rule scan.

Expand the image name to see file hashes, partition offsets and
skipped entries. The summary in `AUDIT/Disk-….json` and the file records in
`AUDIT/Disk-….files.jsonl` travel with the case. Each file record contains a
relative path and either a hash or the reason it was skipped. FAT modification
times use the source's local clock. The working copy's Windows timestamps
are unsuitable for establishing original file activity.

Choose **Parse discovered** to populate Event explorer and Connections.
**Rule matches → Analyze evidence** scans extracted files and checks case
events. Reopening a case uses the saved inventory and working files.

The reader skips unsupported volumes, links, special files, compressed or
encrypted NTFS files and unsafe or conflicting names. It reads the default
NTFS stream and looks for the USN journal's `$J` stream. Use an extracted
folder for other formats.

### Mac collections

Choose the extracted folder that contains `System`, `Library` and `private` in Evidence. Keep each Mac in a separate folder. **Import and discover** checks the file names, paths and headers. **Parse discovered** reads the available version, computer names, login preferences, local accounts, groups, account policy dates, session records and supported OpenBSM audit events.

In Event explorer, search for `macos_window_login` or `macos_failed_login`. **View** shows the source property or byte offset and the available account or session details. Use Connections to follow the user, group and terminal links. The HTML report summarizes each Mac separately.

**Analyze evidence** checks for a local account other than root with UID 0 and for a hidden account with UID 500 or higher listed in the admin group. The second check links entries by short name or directory UUID within one collection. Review the linked account and group records before treating a support account as suspicious.

An account policy can retain the last failed login. The session file is a snapshot. Historical coverage depends on the audit files collected.

Keep `private/var/db/diagnostics` and `private/var/db/uuidtext` together when collecting Unified Logs. You can also import a `.logarchive` folder directly or use JSON or newline-delimited JSON from `log show`. Keep each archive intact. A loose `.tracev3` file can lack the clock and text needed to reconstruct dates and messages.

Search for `macos_unified` in Event explorer to review log messages, processes and subsystems. An effective user ID can link to a local account from the same extracted Mac. An independent archive or export stays separate even if a nearby collection has an account with the same ID.

Import the volume's `.fseventsd` folder to see recorded file changes. Search for `macos_fsevent` and open **View** to inspect the path, sequence number, flags and available file ID. The journal alone cannot establish who made a change, which program made it or the exact time. **Analyze evidence** flags changes to SSH authorized keys and sudo policy files for review. The report includes the linked records and shows gaps in log coverage.

Keep each user's Library folder under the original Users directory. Search for `macos_web` to see browser visits, downloads, quarantine and KnowledgeC activity. **View** on a download shows the recorded destination, available times and redirect chain. A linked quarantine entry opens its own source. If several records fit, VampHunt leaves them unpaired. Check the source device for synced app activity.

Keep SQLite journals with the browser databases. Search Event explorer for `browser_recovered_visit` to review earlier visits or `biome_web_usage` to check site activity and its source device. **View** shows the reason for each result. A site reference can come from a background request. It cannot identify a private browsing session.

To compare an older copy, keep the same user and profile paths in both folders, for example `Host/Live/Users/dana/Library/Safari/History.db` and `Host/Snapshots/2026-12-20/Users/dana/Library/Safari/History.db`. Import the parent folder. Open **Browser evidence review** in a new report for matched copies, older records and recovery warnings.

**Analyze evidence** can flag a download named like `Invoice.pdf.pkg`. The filename is a lead. Check the recorded finish, any process at the destination and the original evidence before drawing conclusions about execution.

Search for `macos_files_` in Event explorer to review recent documents, applications, Finder locations, Spotlight shortcuts, indexed files and Trash. Open **View** to see the original record, its time source and matching paths. Search terms are available in that view. Keep a Spotlight store with its matching map files and preserve the original user directories.

Open a Trash or Put Back record to check when a file moved into Trash and what happened next. Each action has its own result. **Confirmed** means a successful audit operation recorded the time. **Estimated** gives a range supported by other records. **Unknown** means the records are missing or disagree. A move back to the original path is shown separately. Removing a path leaves open the possibility of another copy or hard link.

Keep the Mac's `private/var/audit`, `.fseventsd` and `Users` folders together when collecting them. These checks run as you view records or generate a report. To compare exported snapshots, import their common folder together. Preserve the original paths under each UTC label, for example `Studio/Snapshots/20261220T080000Z/Users/dana/Documents` and `Studio/Snapshots/20261220T090000Z/Users/dana/.Trash`. Use the recorded snapshot creation times for the labels. VampHunt reads exported files only.

**Analyze evidence** checks for recent programs in temporary folders, files in Trash with a matching recent item, and Spotlight shortcuts that match downloaded installers, apps, command files or disk images. Check the supporting records before drawing conclusions about execution or deletion. New reports include **Mac file activity and Trash**.

Search for `macos_net_` in Event explorer to see Wi-Fi, DHCP, process counters and device records. To find volume changes in the filesystem journal, search for `macos_fsevent` and `Volumes`. Open **View** on a join to follow its matching lease. A saved or nearby Wi-Fi network alone cannot establish a connection.

Keep the original Mac directory structure and any SQLite journals. To include device inventory, supply a System Profiler JSON export with the USB and storage sections together. **Analyze evidence** checks open Wi-Fi joins against local leases, flags mounted USB volumes in the inventory and highlights process counters of at least 1 GiB sent over a single network type. A counter alone cannot identify a particular transmission or file. Find these records in **Mac networks and external devices** in a new HTML report.

Search for `macos_access_` in Event explorer to see Terminal sessions, shell history, SSH, Screen Sharing and sudo. Open **View** to inspect the saved command, matching public key or earlier failed logins. Command history can repeat across Terminal windows. Look at the source file and session before counting commands.

**Analyze evidence** checks for a successful remote login after repeated failures, direct root SSH authentication, sudo entries allowing all commands without a password, and shell startup paths in temporary folders. One click runs these checks with the rest of the rules. New reports include **Mac Terminal and remote access**.

Search for `macos_app_permission` to see privacy decisions. Open **View** to trace a permission through the app, startup entry, package file list and installer. Where the path and times agree, follow the package back to a browser download and quarantine record. A permission timestamp records the last change. Only separate evidence can show whether an application ran or used that permission.

Search for `macos_app_` to include installation history, Gatekeeper and XProtect. **Analyze evidence** checks XProtect diagnostic signatures, the last recorded Gatekeeper rejection and sensitive permissions linked to a startup target. The **Mac installations and permissions** section in a new report includes the supporting evidence.

Search for `macos_launch`, `macos_login_item` or `macos_background` to review programs configured to start. Open **View** for the target, argument list and launch conditions. A linked override can disagree with the original job. The background task record shows the saved permission separately. For login items inside an app bundle, the viewer keeps the recorded URL and the resolved target.

A startup review shows how strongly the available evidence supports execution.

- **Confirmed** links a launchd job with its child process on the same Mac and boot. The process ID, executable path and reliable times must agree within two seconds.
- **Corroborated** means a matching job or executable appears in the logs, but the full link is missing.
- **Configuration only** means there is no matching execution record. A file change alone stays in this category.
- **Conflicting evidence** identifies different targets, competing job definitions or inconsistent records. Follow the links to compare the sources.

A confirmed match covers an observed launch. The saved job file may have changed since then. Its current contents and enabled state cannot establish the arguments used at that time.

**Analyze evidence** checks launch jobs and login items that point to Downloads or temporary folders and flags legacy login or logout hooks. The report includes the first 50 startup records and their supporting evidence. The full argument list stays in Event explorer.

In Event explorer, choose **View** to see the evidence behind a Mac record. **Confirmed** identifies a directly recorded outcome or time from a matching clock or dated export. **Corroborated** shows when records agree. **Estimated** uses the trace header and elapsed clock ticks. **Unknown** means the records are missing, ambiguous or in conflict. You can open each linked record to check the source.

Keep detached clock files under the same collection root. A dated log export at that root can help verify a native entry when its boot, ticks and thread agree. The parser also checks other traces from the same boot for missing message text. Estimates stay out of the verified timeline. The report summarizes these checks and includes the evidence behind selected findings.

A file audit operation can support a journal change when its path, change type and file ID match. Related log and login records can add context. User IDs and times belong to the supporting records. A path alone cannot establish who changed a file. New folder imports record the source file's modification time. Extraction can affect that time.

### Linux collections

Import the extracted host directory on the Evidence tab. Keep `etc` and `var/log` in place. Parser jobs recognizes `os-release`, `hostname`, `passwd`, `group`, `auth.log`, `secure`, `audit.log`, binary systemd journals and JSON lines exported by `journalctl -o json`. Authentication and audit logs can include numbered, dated and gzip-compressed rotations.

Open a journal entry to check the service, boot ID, sequence number and available message. In **Filters → Event type**, select `audit_exec_success` or `audit_exec_failed` to distinguish outcomes. The audit source record lists the lines grouped into that event. VampHunt groups sibling audit rotations in one job. Each source line names its original file. Keep different hosts in separate folders, especially if their logs omit the node name.

If a journal is damaged, Parser jobs shows how many entries were recovered and how many the header reported. Search Event explorer for `Recovered` to inspect their sequence numbers and original byte offsets. New HTML reports include a warning. The original journal stays untouched. Previously saved cases keep their original results until you choose to parse again.

Manual analysis flags messages with journal priorities 0 through 2 and successful executions from `/tmp`, `/var/tmp` or `/dev/shm`. The execution rule checks the executable recorded by the system call. A path in a command argument or a failed attempt alone cannot trigger it.

In Event explorer search for an address or account, or filter by the `ssh_failed` event type. Open a record to check the source line and original time. A syslog entry without a year stays undated unless the same event can be matched to a dated record. A sudo record shows the decision and program name. It does not establish that the program finished.

Choose **Analyze evidence** in Rule matches when ready. The Linux rules flag a non-root account with UID 0, accepted SSH authentication for root and three failed attempts followed by an acceptance in ten minutes. The last check requires the same file, host, account and remote IP, plus reliable times. Open the linked records before drawing a conclusion.

#### Login sessions, running processes and access settings

Keep one folder per host and capture. On **Evidence**, choose **Import and discover** for a new collection or **Refresh inventory** to find these files in a saved case. Parse the records you want to review. Opening a case leaves earlier work in place.

| Question | What to look for in Event explorer |
| --- | --- |
| Who signed in? | Compare `login_failed` in btmp with `login_session` and `session_end` in wtmp. Paired records show a duration and the login's byte offset. Check `session_snapshot` for utmp and `last_login` for lastlog entries indexed by UID. |
| Which process held a connection? | Search the IP address and select `socket_holder`. **View** shows the process, descriptor, inode and network table line. Each saved `proc` folder is one job. **Connections** links parents, children and sockets in that snapshot. |
| Which accounts have configured access? | Check `authorized_key` for SSH fingerprints and `sudo_grant` for the listed user or group, host, run-as user, password tag and command. Profiles come from the collected paths. |
| What could run when a shell starts? | Review `startup_source` and `startup_program`. Check process or audit records for evidence of execution. |

Choose **Analyze evidence** to look for a login after repeated failures, SSH keys listed for root, broad passwordless sudo entries, temporary paths in shell startup files and processes in temporary directories holding sockets. Open the linked records in each match. New HTML reports include the supporting details.

The process reader needs saved text copies of the `exe` and `fd` link targets for those fields. A socket can have multiple holders. Configuration entries alone cannot establish actual access. Keep the original files to check includes, conditional statements and site-specific settings.

#### Packages, network activity and desktop files

Keep the original directory names when copying files. Choose **Import and discover**, then **Parse discovered**. Use the following searches and filters in Event explorer.

| Question | Where to look |
| --- | --- |
| Which packages changed? | Search for the package name. Check the manager, action, versions, source line and transaction state. APT and dpkg can describe the same change. |
| Which addresses appear in firewall logs? | Search for the address, then filter by `firewall_block` or `firewall_allow`. DNS and hosts entries describe configuration. |
| Which TCP ports were listening? | Filter by `tcp_listen`. Review the local address, UID and socket inode. Compare with `tcp_established`. Socket snapshots have no observed start time. |
| What happened to a path? | Search by filename. Check `recent_file`, `file_trashed`, `audit_path_create`, `audit_path_delete` and `audit_path_change`. Open the audit source to see every path in a grouped operation. |

Use **Analyze evidence** to review removal entries for logging packages, wildcard listeners on selected remote access ports and Trash entries under `/etc/` or `/var/log/`. Check later events for a reinstall or restore. Open the source record to see the original time and how the UTC value was obtained.

#### Containers and startup files

Keep one host snapshot per folder. Include its Docker container directories, collected logs and saved `proc/PID/cgroup` files with the matching process records. A saved `docker-inspect.json` can go at the root of that host folder. Preserve the original paths for Kubernetes logs under `var/log/pods` or `var/log/containers`. Use regular files for captured logs.

In **Event explorer**, search for a full container ID, a pod name or a phrase from the first 320 characters of a log message. **View** shows the message and its source line. For CRI messages, the final record can show a reassembled message alongside the original text and line numbers. A gap leaves the fragments separate. Docker local logs and Podman k8s-file logs are also supported. Log messages can contain sensitive information. Review any selected events before sharing a report or CSV.

In **Connections**, follow a process to its container, image, mounts and logs. In **Rule matches**, choose **Analyze evidence** to check for privileged settings, Docker socket mounts, writable host root mounts and temporary paths in preload or desktop startup entries. Review the linked records to distinguish a setting from observed activity. The event types `module_config` and `module_snapshot` show modules listed for startup and modules seen in a captured system.

Open a container event and select **View** to see which files support its identity. **Confirmed** requires the same full ID from more than one kind of evidence under the same host root. **Inferred** indicates a single source type or a unique matching Kubernetes log copy. **Unresolved** means evidence is missing or conflicts. These labels refer only to identity. A matching process or journal does not prove which privileges were used.

The HTML report lists recovery counts when messages were reassembled, records were skipped or fields were missing. Existing cases open with their saved results. Refresh the inventory and parse the affected files to apply the new checks.

#### Linux clock and socket checks

Keep each host in its own folder with the original directory structure. **Import and discover** checks the host's clock settings against logs and checks socket addresses against CPU, executable and network data. In **Evidence**, open **View checks** to see what supported each result. The HTML report includes the checks used during parsing.

- **Confirmed** means independent checks agree. **Inferred** means there is useful evidence with less support. An offset inferred from logs applies only within the observed interval.
- **Conflicting** means the inputs disagree. **Unknown** means the checks lacked enough usable data. The affected fields stay unresolved. Event explorer shows the raw socket values and both possible readings when the byte order is uncertain.

Reopening a case leaves its results in place. To apply these checks to an older collection, choose **Refresh inventory** in Evidence and parse the affected files again. Run **Analyze evidence** when ready.

#### Shell history and scheduled work

Keep the original paths for `.bash_history`, `.zsh_history`, `etc/crontab`, `etc/cron.d`, user cron spools and systemd service and timer files. For user crontabs the filename supplies the account. A history profile is inferred from its directory. Standalone shell history and cron files are shared by several operating systems.

In Event explorer, search by program name, schedule or unit. Use **View** to inspect the source lines and command. Event summaries omit arguments. Parser databases, backups and source records can still contain secrets. Treat them as sensitive.

Three rules look for direct program paths under `/tmp/`, `/var/tmp/` and `/dev/shm/` in history, cron and services. Review the linked entry and check the host logs for actual execution. Timer schedules and service definitions remain undated. Drop-ins are shown separately from the base unit.

### Windows collections

Event explorer shows SRUM traffic totals by application or service and account
when the database contains those details. Select `srum_network` in the
event type filter. The totals can cover more than one run.

Windows Search indexes show which items Windows recorded. To see File
Explorer queries, parse the user's NTUSER.DAT and select `explorer_search`.
VampHunt also reads Timeline databases, Program Compatibility Assistant logs
and Windows Error Reporting files. Keep the matching `-wal` file with
`Windows.db` or `ActivitiesCache.db` when available.

Clipboard text can appear in **View** on the original Timeline record.
Treat parser databases and case backups as sensitive. The normal event
summary and generated report omit the clipboard text.

For WMI subscriptions, keep `OBJECTS.DATA`, `INDEX.BTR` and the available
`MAPPING1.MAP` through `MAPPING3.MAP` files together. VampHunt offers one
job for the repository. Inspect the filter, consumer and binding in Event
explorer. Connections shows which consumer is bound to each filter.

Keep each host and volume in its own folder. For example, put `$MFT` and
`$J` together under `HostA\D\`. VampHunt also recognizes
`HostA\D\$Extend\$UsnJrnl\$J`. It uses the single-letter folder as the
drive label. If that label is missing, paths have no drive letter.

In Event explorer, look for `alternate_name`, `named_stream` or
`file_change`. Open an MFT record to compare Standard information
(`$SI`, 0x10) and File name (`$FN`, 0x30) side by side. Select another name
to check its own timestamps. **Full precision** shows the fractions of a
second. A difference on its own doesn't establish timestomping.

Search for `Zone.Identifier`, `ZoneId=3` or a download domain to find
recorded download details. Open the file or the stream to review the URLs
and the original stream text. Older results can show the stream name
without its contents. Parse the original `$MFT` again to read the new fields.

The journal supplies the filename at the time of the change. Its folder
path comes from the collected MFT and may have changed since then.
When the parent cannot be verified, the filename stays visible on its own.
Existing cases keep their saved results. Parse the original files again
to get these fields.

An extracted NTFS `$LogFile` has its own parser job. Search for a filename,
log sequence number or operation. The source record includes the file offset
and any available redo and undo details. File timestamps describe metadata
carried by the operation. The transaction itself stays undated.

The SOFTWARE hive supplies network profiles, local connection dates and
available gateway and DNS details. The browser job also reads Firefox
bookmarks, saved download destinations and Chromium keyword searches.

VampHunt can now read task definitions, PSReadLine history, Chromium visits and
downloads, and Firefox visits. Keep browser journals alongside the database.
The Registry job decodes UserAssist, BAM, DAM, ShellBags, recent documents,
Open/Save and LastVisited history, saved Remote Desktop targets, service
settings and USB device history. Keep the original profile folders, including
`NTUSER.DAT` and `UsrClass.dat`, and the host's `SYSTEM` hive. Leave each
hive's `.LOG1` and `.LOG2` files beside it. Check Parser jobs for warnings
about missing or incomplete transactions.

VampHunt also recognizes Defender DetectionHistory files. Search Event
explorer for a threat name and open its source to review the reported
resource, detection ID and available tracking details. A detection alone
cannot establish whether the file ran or Defender removed it.

For a saved case, select **Evidence → Refresh inventory** to find newly
supported files. Search by path or type and use **Parse** on an individual
file. **Parse discovered** runs the whole collection, including items outside
the current results. Each job writes a new database, so rerunning completed
jobs can add duplicate timeline entries. Existing cases keep their earlier
results until you choose to run another job.

The new rules flag task actions in common writable locations, selected
PowerShell history entries and downloads with misleading double extensions.
They also surface Defender detections and show available service settings
when a service executable is in a user-writable folder.
Select **Analyze evidence** to run them. Check the source before reporting
execution or a successful download. Review any URLs and command text that
will appear in an exported report.

### Case flow

The highlighted card shows the open view. Checkmarks show completed work.
Opening a different view never advances the workflow or starts a scan.

- **Evidence** opens after creating or opening a case. Discovery must find a
  readable evidence file before **Parser jobs** opens.
- **Connections** opens after one successful individual job or a fully
  successful batch. Failed, cancelled and incomplete batches do not count.
  A retry keeps progress from earlier successful runs on the same evidence.
- **Report** opens when the investigation database contains a relationship
  between a user and a host, a process and a path, or a profile and a history file. Generating an
  HTML investigation report completes the final step. CSV exports are separate.

Reopening uses the saved inventory, parser history, relationship count and
report files. The raw evidence can be offline while you review saved work.
Opening a case never starts discovery, parsing or a rule scan. New discoveries
save the artifact list in `AUDIT/evidence-inventory.json` using relative paths
so the list travels with a case backup. For older cases, VampHunt can recover
progress from import records, job history and normalized data. Use **Refresh
inventory** on Evidence if you need to rebuild an older case's artifact list.

### Script Lab

Run PowerShell 7, Bash, Zsh or Python in a disposable Linux VM on Windows x64.
The Windows release includes the runtime. Enable Windows Hypervisor Platform
and CPU virtualization to run scripts. No guest installation is required.
Explore a collected folder or a disk image before import. The terminal
keeps your working directory between commands. Use `cd C:\Windows\Temp`
in PowerShell or `cd /var/log` in Bash when those folders exist.
The editor runs each script in a fresh VM. Read EVTX logs, registry hives and Apple property lists directly.
Case helpers expose parsed events, MFT timestamps, registry values,
relationships and rule matches. Read-only SQL also works without the VM.
See [Script Lab](docs/SCRIPT_LAB.md) for setup, examples and evidence handling.

### Reviewing large cases

**Event explorer** loads one page at a time. Filter choices load the first time
you open **Filters** and refresh after parsing. A broad text search may still
need to scan the whole database. Use **Stop search** to keep the last page, or
switch tabs to cancel the search. Neither action stops a parser.

Click a column heading to sort all matching events. Drag the heading to
move it or drag its edge to resize it. Right-click a value to copy it, keep
only matching records or exclude them. Enter a page number and press Enter
to jump. **UTC** starts at a time you choose. **CSV** exports all matching
events in the displayed order, including columns hidden on screen.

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

Use the engine, source and review filters to narrow the list. Click a
linked event count to see its records. **Add to finding** appends the
match to your current draft. Check the supporting events before saving.
Marking a match **False positive** records your decision in the case.
It still appears in reports if its severity is included.

**Connections** shows an initial grid while a background worker arranges the
map. You can switch layouts, search for an entity or leave the tab while it
loads. Select a node and choose **Focus on this branch** to see its direct
neighbors. **View events** lists the records behind a supported link.
**Search events** looks up the target when there is no direct record link.
Choose **Show all** to return to the loaded map.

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
- 64 VampHunt rules covering Windows artifacts, Mac accounts, groups, startup settings and filesystem changes, Linux accounts, SSH, shell history, startup settings, scheduled work, journals, audit events, packages, listeners, containers and Trash entries.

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
and OS release files, and recognized Mac system, account, startup, session, log and journal files provide OS signals.
An executable alone cannot establish the host OS. An NTFS master file table
can enable Chainsaw without identifying the host.

**Auto** excludes only explicitly incompatible YARA `os` metadata after
checking YARA-X dependencies. Generic rules, private helpers, referenced rules
and compatible multi-OS rules stay eligible. Mixed or unidentified evidence,
unreadable inputs, recognized binaries from another platform and unrecognized
pack formats keep the full pack. Choose **All YARA rules** for a broad hunt,
especially for payloads in scripts and archives. OS estimates are heuristic.

Hayabusa uses compatible EVTX logs. Chainsaw selects the event log and/or MFT
rule folders. A Linux or macOS collection uses its own correlation rules.
Mixed cases can use rules from all three systems on their respective records.
Correlation requires parsed events. The last scan shows the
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

VampHunt updates the bundled parser from v0.2.6 and v0.2.7 automatically
when the new app starts. If the parser has been replaced with a different
build, open **Updates** to review it.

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

This tree uses [Vamparser](https://github.com/nullvamp/Vamparser) 0.24.0. Place the approved build at
`src-tauri/binaries/vamparser-x86_64-pc-windows-msvc.exe`.
For development builds from source, review the resulting binary and set
`APPROVED_VAMPARSER_SHA256` to its hash before compiling VampHunt.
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

After a Windows release build, run `node --test tests/scriptLab.integration.mjs`
with Node 24 and Windows Hypervisor Platform enabled to check every template against the compiled reader.

See [workflow validation](docs/WORKFLOW_VALIDATION.md) for the Windows
collection test and [release instructions](docs/RELEASING.md) for packaging.

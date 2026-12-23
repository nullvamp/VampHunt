# Workflow validation

## Large disk imports

Run these tests against the compiled Windows app. Each uses a temporary
64 MiB FAT image with 128 folders and a deleted file at the end.

```powershell
python tests/disk_image_large.py src-tauri/target/release/vamphunt.exe
python tests/disk_image_large.py src-tauri/target/release/vamphunt.exe --live
```

The first import checks more than a million deleted records. The second
uses compact import to walk over a million live files before recovery.
Both verify the recovered contents, the audit hash, free space processing
and the original image hash.

## Disk images in 0.4.4

```powershell
$env:VAMPHUNT_IMAGE_FIXTURES = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
python tests/disk_image_sample.py $env:VAMPHUNT_IMAGE_FIXTURES --fixtures
python tests/disk_containers.py $env:VAMPHUNT_IMAGE_FIXTURES
cargo test --locked --manifest-path src-tauri/Cargo.toml --lib disk_image:: -- --include-ignored --skip filesystem_fixtures --skip ntfs_and_ext_files --skip mac_exfat_and_ntfs_data --skip deleted_fragments_require_every_cluster_to_be_free
```

Open a file and drag the divider above its preview. Reopen the explorer to
verify the new height. Check arrow keys and double-click reset. Find
`auth.log` with **Search disk**, bookmark it, then export a copy and compare
its hash with **Calculate SHA-256**. Exporting again to the same path must
leave that copy intact.

For a separate compact import of `Segments.E01`, leave recovery off. Check
for five parser inputs and no `note.txt` in the working copy. Reopen the
case, enable the original disk option in Rule matches and run a YARA-X rule
matching `VampHunt disk image sample`. Verify the report identifies
`note.txt` and that the temporary copy was removed. Repeat on a disposable
copy after changing one segment. The scan must reject the changed source.

Before importing, select `Recovery.vmdk` in **Evidence** and choose **Browse image**. Open `var/log/auth.log`. Check for four records containing `192.0.2.7`. Calculate SHA-256 and compare with the file after import. Switch between Text and Hex. Return to the volume root and turn on **Deleted**. The deleted `_OST.TXT` should show the marker and `_EUSED.TXT` should report reused or incomplete blocks.

In **Volume hex**, jump to byte `56320` and select **Text**. The free space marker starts there. Close the image and verify that the case has no new extraction, audit summary, parser jobs or rule scans. Repeat after a normal import and case reopen using **Tools → Image explorer**. If the disk is offline, verify that saved evidence still opens.

The container tests compare fixed and dynamic disks, Hyper-V checkpoints and VMware snapshots with `Recovery.dd` byte for byte. They check that a snapshot can clear an inherited block and that the wrong parent, missing segments and incorrect acquisition hashes all stop import. To keep the E01 and Ex01 samples for a desktop test, set `$env:VAMPHUNT_SAMPLE_OUTPUT` to an empty folder before running the tests.

To check real Hyper-V output, run these optional commands in a new test folder after generating the fixtures and before the Rust tests. They use the local Hyper-V PowerShell module. They only create test files.

```powershell
$dir = $env:VAMPHUNT_IMAGE_FIXTURES
foreach ($ext in 'vhd', 'vhdx') {
    Convert-VHD -Path "$dir/Fixed.vhd" -DestinationPath "$dir/HyperV.$ext" -VHDType Dynamic
    New-VHD -Path "$dir/Checkpoint.$ext" -ParentPath "$dir/HyperV.$ext" -Differencing
}
```

For a split image, open `Segments.E01`. Check that Evidence lists four files with individual hashes. Compare the media hash with `Get-FileHash "$env:VAMPHUNT_IMAGE_FIXTURES/Recovery.dd"`. Repeat with `Child.avhdx` and check that the report includes `Base.vhdx`. An import of `External.vmdk` should list five source files, including both flat extents.

Open `Demo.vmdk` in **Evidence** and choose **Import and discover**. Expect six files on one FAT16 volume starting at byte 1,048,576. **Parse discovered** runs five jobs and creates nine events. Reopen the case and search for `192.0.2.7` in Event explorer. Check the four SSH records against `var/log/auth.log`.

Run **Analyze evidence** once. The sample triggers VH-LNX-002 and VH-LNX-003. Include the matches in a report and compare the original image hash with `Get-FileHash`. Open `Demo.dd` in a separate case to compare results.

Import `Recovery.vmdk` with both recovery options selected. Check for one recovered `_OST.TXT`, one metadata-only `_EUSED.TXT`, 4,140,032 free bytes and one PNG at disk offset 1,104,923. The deleted name pointing to the live note must never get a copy of that note. Compare against `fls -o 2048 -d -r Recovery.dd` and `blkls -o 2048 -l Recovery.dd`. The first free sector is 106 relative to the partition. A test YARA rule for the string `VampHunt free space marker` should only match the `.vhfree` file. Parser discovery should still find five jobs.

For the additional filesystem test, set `VH_FS_IMAGES` to a new directory.
Place these files there and verify the hashes. Download the image contents
for Git LFS files.

| Source | Local filename | SHA-256 |
| --- | --- | --- |
| [dfVFS](https://github.com/log2timeline/dfvfs/tree/9e549115f12b5a926b1ddf7eb3d057be2529e891/test_data) apfs.raw | apfs.raw | `e3e3adcbbf189403d892b013d6cba155f2e58e42ff5eb541ec681c37a91a3f29` |
| dfVFS hfsplus.raw | hfsplus.raw | `03cfaa73e1bc61ee19d285252ae6919afc9990506ad1c2919249d1e11d289b08` |
| dfVFS apfs_encrypted.dmg (raw partition table) | encrypted.img | `33fe6f183aeb1a95fec68efdab17d59aedbad3d8ef1a117d411117376d9d8485` |
| [Sleuth Kit](https://github.com/sleuthkit/sleuthkit_test_data/tree/abcb05bd7f01313115d213dcd83826989fe93535) exfat/exfat1.E01 | exfat1.E01 | `9249cbb06fef129cc411b5e1e65a6780cafad4dfa9f3566c583b5968504e5153` |

Run `python tests/ntfs_streams.py path/to/ntfs-0.4.0/testdata/testfs1 $env:VH_FS_IMAGES`
to create `streams.img`, `fragments.img` and `reused.img`. Then run
`cargo test --locked --manifest-path src-tauri/Cargo.toml --lib -- --ignored mac_exfat_and_ntfs_data deleted_fragments_require_every_cluster_to_be_free`.
For a multi-volume check, open `apfs/apfs_pool.E01` from the same Sleuth Kit
repository and search all volumes for `teste5`.

The optional filesystem and explorer tests use `testfs1` from the ntfs 0.4.0 test data saved as `testfs1.img`, plus the two small all-types images from ext4 0.9.0 and its sparse all-types-big image converted to a single-file VMDK named `ext4.vmdk`.

## Mac Trash activity in 0.3.20

```powershell
$env:VAMPHUNT_MAC_TRASH_SAMPLE = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
python tests/mac_trash_sample.py $env:VAMPHUNT_MAC_TRASH_SAMPLE
cargo test --locked --manifest-path src-tauri/Cargo.toml --lib mac_files::trash -- --include-ignored
```

The synthetic case contains 30 files. The 21 jobs produce 48 events. The test reopens the case and checks the move and removal of Old.pdf, the return of a file with the same name in another collection and a time range supported by two journal entries and two audit operations. Only one pair of snapshot exports supplies a range. The other pairs contain duplicate or different content. The original Trash rows stay undated. A manual scan produces three leads and repeating it adds none.

## Mac file activity in 0.3.19

```powershell
$env:VAMPHUNT_MAC_FILES_SAMPLE = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
python tests/mac_files_sample.py $env:VAMPHUNT_MAC_FILES_SAMPLE
cargo test --manifest-path src-tauri/Cargo.toml --lib mac_files_sample_workflow -- --ignored
cargo test --manifest-path src-tauri/Cargo.toml --lib mac_files_
```

The generated sample has 13 inputs, 11 jobs and 17 events. Optionally copy the macOS 12 [Plaso Spotlight store](https://github.com/Sootmark/spotlight/tree/main/tests/fixtures/plaso/spotlight-12) and its twelve dbStr files into `.Spotlight-V100/Store-V2/11111111-2222-3333-4444-555555555555` under the sample directory. Use only `store.db` for this test. The expanded sample has 12 jobs and 20 events. Check the recent reference to /LICENSE against file ID 18.

The first rule scan should yield VH-MAC-019, VH-MAC-020 and VH-MAC-021. The second scan adds no leads. Check that the two Brief.pdf locations stay distinct and that the missing Old.pdf has only Finder metadata. Search text and file contents should stay out of the generated report.

## Mac networks and external devices in 0.3.18

```powershell
$env:VAMPHUNT_MAC_NETWORK_SAMPLE = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
python tests/mac_network_sample.py $env:VAMPHUNT_MAC_NETWORK_SAMPLE
cargo test --manifest-path src-tauri/Cargo.toml --lib mac_network_sample_workflow -- --ignored
cargo test --manifest-path src-tauri/Cargo.toml --lib mac_network_rejects
cargo test --manifest-path src-tauri/Cargo.toml --lib mac_network_large_usage -- --ignored --nocapture
```

The generated sample contains ten inputs and 30 events. One Wi-Fi join has a matching lease, while the same name in lowercase stays separate. The test follows both USB inventory records, checks for a single volume lead, and compares outbound counters one byte apart. Failed mounts and messages from an unrelated process remain ordinary log records. Three leads appear on the first scan, with no new leads on the second. The report escapes the volume label and excludes raw DHCP packet data.

The large test creates 100,000 process counters. It reads a page of 100 events, opens the original row, checks for one outbound lead and verifies that the report limits the preview to 25 entries. Printed timings exclude rendering in the desktop window.

## Mac Terminal and remote access in 0.3.17

From the project root, use Python 3.11 or newer and the packaged parser to run the generated case.

```powershell
$env:VAMPHUNT_MAC_ACCESS_SAMPLE = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
python tests/mac_access_sample.py $env:VAMPHUNT_MAC_ACCESS_SAMPLE
cargo test --manifest-path src-tauri/Cargo.toml --lib mac_access_sample_workflow -- --ignored
cargo test --manifest-path src-tauri/Cargo.toml --lib mac_access_large_history -- --ignored --nocapture
```

The sample has 15 files and 25 events. Importing them in reverse order tests whether the Mac name reaches earlier events. The sample covers a matching public key, a sudo message with a saved command and policy, and a Terminal session with a restoration marker. A standalone Unified Log export keeps its own identity. The test checks for four rule matches and no new leads on the second run. The key comment and command argument have distinctive values that must stay outside the HTML report.

The large test generates 100,000 dated shell commands. It checks the final count, the newest 100 rows, the most recent source command, zero correlation matches and the 25-entry report limit. It adds a single analyst finding to generate a report and checks that the argument marker stays out of the report and summaries.

The default tests cover a single session history import and check that OpenSSH files under a Windows profile do not change the rule scope. The retry test separates services, hosts, users and addresses. It includes repeated timestamps, the ten-minute boundary, invalid users, an undated record and an intervening successful authentication.

The installed Windows build completed all 15 jobs. All 25 events resolved to their source rows. One scan returned four leads. The SSH retry lead included the successful authentication, three earlier failures and the matching public key. The test reopened both the access case and the application case from 0.3.16. All five workflow steps stayed complete. No new jobs or scans started. The original evidence, parser output, audits and report hashes stayed unchanged.

## Mac installations and permissions in 0.3.16

Run `cargo test --lib macos_workflow` in src-tauri with the pinned parser in binaries. The permission test creates two users with the same bundle identifier. Only the matching account receives a startup link. A denied permission and an executable in another user's home stay out of the rule. Selecting a single package file list imports its own receipt and skips adjacent packages.

For the full test, generate a fresh 23-file Mac application collection. From the repository root in PowerShell, run

```powershell
$env:VAMPHUNT_MAC_APP_SAMPLE = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
python tests/mac_app_sample.py $env:VAMPHUNT_MAC_APP_SAMPLE
cargo test --manifest-path src-tauri/Cargo.toml --lib mac_app_sample_workflow -- --ignored
```

The collection uses generated plists, SQLite databases, a package file list, a log export and installer logs. The extra process checks use generated case records. An export with no shared collection identity, a process from another account and a pre-installation log stay separate. A second matching app makes the executable ambiguous. A second manual scan creates no duplicate leads.

The installed Windows app completed 22 parser jobs and produced 34 events. All 34 linked back to their original rows. The manual scan found four leads. The permission lead linked 14 events, including the app, startup entry, package list, receipt, installer, download and quarantine record. The report contained all four leads and omitted the private test values. Evidence hashes matched before and after the run.

Both the new case and a 25-event case from 0.3.15 reopened with all five steps complete. In the new case the permission opened the original browser download. The older case retained recovered visits. Neither case started a job or scan on reopening. Event, relationship and lead counts and the hashes of evidence, processed files, audits and reports stayed unchanged.

## Browser recovery in 0.3.15

Run `cargo test --lib browser_recovery` and `cargo test --lib mac_browser` from src-tauri with the pinned parser in binaries. The Mac collection separates two accounts and two hosts. The test covers a conflicting Biome device, synced history, missing current records, two LevelDB files in one job, ambiguous DNS records and the five-minute time window. A 65-record test checks that an incomplete search cannot create a unique match. The Windows test compares a shadow copy with an active profile and a separate Linux profile using the same account and visit. An HTML test checks escaping of source locations.

The installed app processed 19 synthetic files in 18 parser jobs. All 25 events resolved to their source rows. Two visits came from earlier SQLite views. The Safari snapshot contained one matching visit and one with no current match. The manual scan linked the sample download, quarantine entry, cookie metadata and local Biome record under `VH-MAC-008`. A remote device with the same domain and time stayed separate. The cookie and storage control strings did not appear in the report or parser databases.

The test reopened the new case and an older 12-event case, checked the five completed steps, looked up the download in Connections and opened a linked quarantine record in Event explorer. No new parser or detection run started. Event, relationship and lead counts and file hashes for evidence, parser output, reports and audits were unchanged. The Biome files in this test were generated for the supported layouts.

## Mac browser evidence in 0.3.14

Run `cargo test --lib mac_web` from src-tauri with the approved Vamparser build in binaries. The tests import a live Safari WAL and a synthetic collection containing two users, two captured systems, redirect hops, repeated URLs, quarantine records and a synced app. They check original hashes, profile paths, source review, event links, the manual rule, repeat scans and escaped HTML.

The process check uses synthetic Unified Log events to exercise the account, timing and app path boundaries. The parser tests cover committed SQLite WAL rows, older Chromium schemas, Firefox annotations and Safari fractional dates independently.

The installed Windows build processed a nine-file sample into 12 events. The manual scan linked a Chrome download named `Invoice.pdf.pkg` to its quarantine entry under `VH-MAC-008`. After reopening, Connections found the destination and Event explorer opened the linked source from the download. All input and parser-output hashes matched. An earlier 1,678-event case retained all five completed stages, 285 relationships and its saved lead. Reopening neither case started new jobs or scans.

## Mac launch evidence in 0.3.13

The installed app ran four jobs on a training collection with [Monterey logs](https://github.com/Sootmark/unifiedlog/tree/94edc049177f433de621d509c54d3e0131ce17a9/tests), [synthetic version 16 background tasks](https://github.com/piedol/kipimo/blob/93003c628e28604a48b8270ee18e8a5ba96ff478/crates/startup/tests/fixtures/btm-v16-synthetic.btm) and four constructed daemon definitions. All 1,678 events resolved to their original rows. The case contained 285 relationships. Parser outputs and the source manifests matched their recorded hashes.

Event explorer and the HTML report showed the following results.

| Training definition | Result | Supporting observations |
| --- | --- | --- |
| runningboardd | Confirmed | Launchd and a process record agreed on PID 368, the boot and the executable. The timestamps were 20 milliseconds apart. |
| dasd | Corroborated | The job started. The sample lacked a matching child log. |
| contextstored | Conflicting evidence | The child PID identified a different path from the one in the test plist. |
| Unobserved | Configuration only | The source contained the setting alone. |

The launchd link opened the child ID and recorded reason. A manual scan created one lead for the conflicting target, linked to the job, launch record and child process. Reopening the training case and the earlier 0.3.12 case restored completed workflow steps and saved reports without rerunning jobs or scans. All 133 checked case files retained their hashes.

## Mac startup in 0.3.12

The installed Windows app processed a 12-file Mac sample in ten jobs. Event explorer showed 16 events. Connections showed 30 relationships. A manual scan returned three leads with six links to source events. Each normalized record resolved to its source row. The inputs, manifests, parser executable and output databases matched their hashes.

The launch agent in the sample had a per-user disabling override, a matching background task and a recorded change to its plist. The viewer followed the link to the filesystem record. The report included all three checks and kept the test argument out of the HTML. The parser also handled a batch of 500 valid launch jobs and one damaged file.

A second test placed the same synthetic daemon configuration on two Macs. Only the first collection included the trace, clock and string files from the [Sootmark Big Sur sample](https://github.com/Sootmark/unifiedlog/tree/94edc049177f433de621d509c54d3e0131ce17a9/tests). Of 3,210 log events, 575 named the selected executable. Event explorer showed a matching process on the first Mac and configuration alone on the second. No cause of execution was assigned.

The startup case and the earlier 0.3.11 case reopened with their completed steps, reports and matches. No parser or rule scan ran on reopen. The 96 checked files across both cases retained their hashes.

## Mac evidence checks in 0.3.11

Eight jobs in the installed app produced 18 events, 18 relationships and two leads. All 18 records resolved to the original rows. Parser inputs, directory manifests, clock files, output databases and the executable matched their hashes. A detached clock restored two UTC values. One matched a dated export. A separate log archive supplied one header estimate and recovered a message from a different trace.

The SSH lead linked four records. The journal reported a change, the audit trail recorded a successful truncation, a log message described the same path and the session matched the audit user and session ID. The sudo policy lead kept its journal record. A failed file operation remained separate. A separate import test checked original file metadata and rescanning.

Event explorer opened the estimated entry and followed the corroborated change to the audit record. The generated report included all three checks. The new case and two older cases from 0.3.10 and 0.3.9 reopened without new jobs or scans. All 130 checked files retained their hashes.

## Mac logs and filesystem changes in 0.3.10

The installed app imported a synthetic Mac collection, a separate archive without clock data, a log export and a filesystem journal. Seven jobs produced 19 events and 19 relationships. All events resolved to their original records. Input hashes matched the source and case copy. The three directory manifests, seven parser databases and parser executable matched the job audit records.

The three native records with a matching clock and three export records had UTC values. Both events in the separate archive stayed undated and had no host. All eight journal entries kept their sequence numbers without a time, user or process. Manual analysis found an SSH keys change and a sudo policy change. Both leads linked to individual records in the report.

The new case and a 0.3.9 case reopened with all steps complete and no new jobs or scans. Connections found the SSH keys path and the older account. Event explorer opened the journal entry and the older account policy timestamp. The checked evidence, parser outputs, audits and reports kept their hashes across both cases (40 and 45 files).

Separate tests covered direct imports of both folder types, missing clock data, invalid journal lengths, unrelated files, similar paths and repeated analysis.

## Mac accounts and logins in 0.3.9

The installed Windows app identified a synthetic collection of ten files as macOS. Ten parser jobs produced 26 events and 32 relationships. All 26 events resolved to their source records. The input, output and executable hashes matched. The control string in the password hash field was absent from the parser databases and report.

Analysis started manually. YARA-X and VampHunt ran. The other engines had no compatible input. An additional account with UID 0 produced one linked record. The hidden administrator lead linked the user, short name entry and directory UUID entry. The HTML summary showed four accounts, one recorded user session, four audit records and one last failed login timestamp.

The case reopened with all five steps complete. The account was searchable in Connections. Event explorer opened the stored property for the failed login. Reopening the Mac case and a 0.3.8 Linux case created no new parser jobs or scans. The 45 and 79 checked files respectively kept their hashes.

Separate tests checked two Macs with the same account name and directory UUID, two local accounts sharing one audit UID and two rotations of an audit trail. The tests covered parsing group records before users and resolving a host after the account records were saved.

## Container recovery in 0.3.8

The installed Windows build processed 21 synthetic files in 17 jobs. All 27 events resolved to their source rows. Connections contained 25 relationships and the manual scan produced five leads with seven linked events. The same Docker ID appeared in six sources across four types of evidence. A unique copy of a Kubernetes log supplied an inferred ID. A separate test added a conflicting copy and verified that the suggestion disappeared.

The report identified two incomplete metadata records, one damaged export tail, two skipped records and one unknown timestamp. It listed two assembled messages because the same log was collected at two paths. The source view retained the original fragments. The 0.3.7 and 0.3.8 cases reopened without new jobs or scans. All 63 and 79 checked files respectively kept their hashes.

On this test machine the installed app took about 4.5 seconds to process a 100,000-line synthetic log and two host files, from clicking Parse to the last job receipt. All 16 window checks responded. Searching for the last message, opening a source record and viewing Connections succeeded. The relationship count reflected all 100,000 lines.

## Container logs and startup files in 0.3.7

The installed Windows app and Vamparser 0.13.0 processed 17 synthetic files in 13 jobs. The demo produced 21 events and 20 relationships. Every source row resolved and every input and output hash matched. A manually started scan produced five leads with seven linked events. The privileged container lead linked the host configuration, process and saved cgroup. The report included those records and excluded the test arguments, environment value and hidden desktop entry.

A separate test used the same hostname, PID and container ID under two host folders. The process in the other folder stayed out of the container lead. A read-only root mount also stayed out of the writable mount rule. Running the scan twice left the same five leads.

The 0.3.6 and 0.3.7 demo cases reopened with all steps complete. Event searches, source records, rule matches and the generated reports remained available. No new parser or scan jobs started. The 56 files checked in the earlier case and 63 in the newer one kept their original hashes.

A separate Windows UI run parsed a 100,000-line Docker log and two small host files in about 4.3 seconds from the click to the last job receipt. The window responded to 15 checks during the import. Event explorer found the last message and opened a source record. Connections grouped all 100,000 records under one log. The test used short synthetic messages and a local disk. Other collections and machines can take longer.

## Login records, access and process snapshots in 0.3.6

Vamparser 0.12.0 and the installed desktop app processed 16 synthetic files as 11 jobs. The 17 events linked to their source rows. The manually started scan produced five leads with nine linked events. The login lead retained three distinct btmp failures and one wtmp login. The paired logout gave an 11-minute session. The socket lead retained the process and its matching descriptor and network record. The report included the public key fingerprint and excluded the key blob, option value and test arguments. OpenSSH reported the same fingerprint. The reopened case returned the expected records when searching for the event type `socket_holder` and artifact type `linux_sockets`. All 56 checked files retained their original hashes.

A two-host test reused process numbers and IP addresses. An identical failure copied twice on the second host counted once. Only the first host produced a login lead and a socket match. Repeating the scan kept the same five leads. When network evidence and CPU byte order disagreed, Vamparser kept the descriptor and both address interpretations without assigning an address.

A separate sample included 2,000 processes, 1,999 parent links and 500 socket holders. Processing the snapshot and network table after discovery took 1.4 seconds on the test PC, including automation delays. All four window checks during processing returned a response. The earlier 0.3.5 case kept its 18 events, 11 relationships, three leads and all 44 checked file hashes. Reopening it did not start parsing or a rule scan.

## Linux clock and socket checks in 0.3.5

The installed Windows build ran nine jobs on a synthetic Linux collection with Vamparser 0.11.0. Four SSH records matched dated journal entries. The host's timezone supplied UTC times for a package removal and a Trash entry. A fifth SSH record without a dated match kept its original timestamp and an empty UTC field. The CPU and address checks agreed on little-endian socket values. Event explorer showed the original values and both address interpretations.

All 18 events linked to their source rows. The saved assessment digest matched the nine job logs and the HTML report. The input and output hashes matched. Running rule analysis manually produced three leads. Reopening the case restored the checks and all five completed steps. The 0.3.4 case kept its 22 events, 24 relationships and three leads. All 54 files checked in its evidence, audit, report and processed folders kept their original hashes. Neither case started another parser job or scan.

A separate test used two host folders. The confirmed big-endian host supplied a decoded address and five UTC timestamps. The other host kept its unresolved values. Replacing the saved assessment with altered data caused verification to fail.

A synthetic 100,000-row firewall log took 4.1 seconds to parse and normalize after discovery on the test PC. The log mixed hostnames and reached the comparison limit. All 100,000 explicit timestamps survived, with no inferred times. The window responded to all 13 checks during parsing. The search returned the expected record in 0.34 seconds including test automation delays.

## Packages, networking and desktop files in 0.3.4

VampHunt 0.3.4 ran 12 jobs on a synthetic Debian collection with Vamparser 0.10.0. All 22 events linked to their original SQLite rows. The input and output hashes matched the job logs. Manual analysis produced three linked leads in the HTML report, covering an auditd removal entry, a wildcard TCP listener and a Trash entry for a log. The failed package transaction and loopback listener produced no leads. The report excluded test command arguments.

Reopening the case preserved progress and searches for a package, a firewall address and a recent file returned the expected events. The earlier 0.3.3 case retained 31 events, 18 relationships and three linked leads. The hashes of all 21 files in its evidence, processed data, audit and report folders stayed the same. Neither case started another job or scan.

A separate synthetic UFW log produced 100,000 events across 230 grouped relationships. The installed application finished the job in 3.4 seconds on the test PC and responded to all 12 window checks. The timed search returned a unique host in about 0.34 seconds including test automation delays. These timings depend on the collection and hardware.

The automated checks passed 87 backend tests, 18 interface tests and five additional workflow and engine tests.

## Journal recovery and audit rotations in 0.3.3

The installed application used Vamparser 0.9.1. A damaged journal yielded 23 of 24 entries. The job, event summaries and HTML report all indicated recovery. Two critical messages linked to recovered events. A single execution match referenced line 3 in audit.log.1.gz and lines 2 through 4 in audit.log. Both file hashes and all 31 event references matched the source data.

A separate job combined two audit rotations into 100,000 events in 4.9 seconds on the test PC. Connections counted all 100,000 executions. The app responded to all 18 window checks. Opening an earlier 0.3.2 case preserved job history, event and relationship counts, lead links and its report. No scan started automatically.

## Linux journals and audit logs in 0.3.2 · 2026-12-21

VampHunt passed 86 standard backend tests, 18 interface tests and five additional workflow and engine tests with Vamparser 0.9.0. The tests cover SSH retry boundaries across boots and machines, audit events interleaved across hosts, failed execution attempts and repeated scans.

The desktop sample contains a synthetic systemd journal, an audit log, a gzip rotation and an OS release file. Four jobs produced 32 events. Manual analysis returned two critical journal messages and one successful execution from a temporary directory. That event used audit lines 1, 3, 4 and 5. Line 2 belonged to a different event. The unsuccessful execution produced no execution link. The HTML report excluded the argument used as a test marker.

The new case and a saved 0.3.1 case reopened with all five stages complete. Neither reopening launched parser jobs or a scan.

A second desktop case contained 200,000 audit lines across a plain log and a gzip rotation. The two jobs took 4.38 seconds on the test PC. Windows reported the app as responsive on all 16 checks. Event explorer returned the test program in 342 ms including the UI test delay. All 100,000 events resolved to their source rows. Connections counted 99,999 executions of one program and one of another across the two files.

## Linux activity in 0.3.1 · 2026-12-21

The Windows application used Vamparser 0.8.0. All 84 standard backend tests, 17 interface tests and five additional workflow and engine tests passed. The test runner now generates unique job identifiers for concurrent workflows.

Nine generated inputs produced 13 events. The source links and audit hashes matched. Only the four dated history entries had UTC timestamps. The systemd timer referenced the expected service twice. The service definition and its drop-in remained separate.

A manual scan found one lead each for history, cron and a service drop-in. Each lead linked to its original record. The command argument used as a test marker stayed out of the event summaries and HTML. The new case and the earlier 0.3.0 Linux case reopened with the same reports, jobs and matches. No automatic scan started.

One desktop test imported 100,000 generated Bash history entries from gzip and one distribution record in 3.38 seconds. The Windows responsiveness check passed on 12 samples. The test reused the same profile and mostly the same program. Timings can vary on other collections.

## Linux evidence in 0.3.0 · 2026-12-21

The installed Windows build used Vamparser 0.7.0. All 82 standard Rust tests, 17 interface tests and five additional workflow and engine checks passed.

A generated Linux collection contained a release file, hostname, local accounts, groups, an authentication log, a compressed rotation and a journal JSON export. Seven jobs produced 18 events. All 18 linked back to parser rows. The two traditional syslog timestamps stayed local. The group and authentication counts matched the input files.

The manual scan selected Linux, ran YARA-X and case correlation, and skipped Hayabusa and Chainsaw. The three Linux leads appeared in the HTML report. The repeated-failure lead linked three failures and one acceptance. Automated checks also covered IP, hostname and time-window mismatches, undated records and repeat scans. The new case and a Windows case from 0.2.12 both reopened with the original jobs, leads, completed steps and reports.

A second desktop run added 100,000 generated SSH failures from gzip and one distribution record in 14.71 seconds. The window responded to 56 checks during parsing. All source links and output hashes passed verification. The generated log reused 200 addresses. Timings will vary with disk speed, source variety and case size.

## Windows 0.2.12 · 2026-12-21

The installed Windows build used Vamparser 0.6.0. All 81 standard Rust tests, 17 interface tests and five additional workflow and engine checks passed.

The desktop test opened two generated hosts with overlapping record numbers. D used 1,024-byte records and a nested journal. E used 4,096-byte records and a journal beside the MFT. Four jobs produced 25 events. Each linked to the correct source row. Both journal manifests contained hashes of the journal and its local MFT. A stale parent sequence left the name unresolved on each volume.

A manual scan found a single named stream on Review.exe and a two-day difference between its creation dates. Both matches appeared in the HTML report. Zone.Identifier alone produced no named-stream lead. On reopening, all five steps stayed complete. Event explorer found a second name, the stream and the old name from a rename. The earlier nine-job case from 0.2.11 also retained its progress, report and matches.

A separate desktop run added 250,000 generated V2 changes and ten MFT observations in 8.16 seconds. The window responded to all 31 checks during parsing. All 250,010 event links and both output hashes passed verification. The generated journal reused 10,000 filenames and a small set of parent folders. Performance on larger directory trees can differ.

## Windows preview 0.2.11 · 2026-12-21

The Windows build used Vamparser 0.5.0. All 79 standard Rust tests, 17 interface tests and seven additional engine, workflow and report checks passed. The new workflow test connected network use to a launch from the same directory. It rejected a second program with the same name in a different folder. A second scan saved no duplicates.

The following checks used the extracted Windows ZIP.

| Case | Jobs | Events | Checks |
| --- | ---: | ---: | --- |
| Generated Registry, PCA, Timeline, WER and Search collection | 9 | 58 | Event explorer distinguished File Explorer queries from indexed items. The report showed the service and PCA matches with source details. Clipboard text stayed in the parser record. |
| Public [Plaso samples](https://github.com/log2timeline/plaso/tree/a70dde825618050f6ce6c646f12fed386a9b4d73/test_data) | 3 | 28,069 | 27,618 SRUM records, 112 Timeline activities and 339 distinct Search entries. The Search job reported an unclean shutdown. Scanning produced no matches. A manual finding linked a DiagTrack network usage record to the report. |

The app classified both collections as Windows. No scan started during parsing. All 28,127 event references resolved, and SQLite integrity checks and file hashes passed. Both cases reopened with five completed steps, the original jobs and one generated report each. The searches for clipboard history, PCA launches, DiagTrack and an indexed shortcut returned the expected event types.

The 0.2.10 training case also reopened with all five steps complete. Its 47 events, 11 relationships, two matches and three supporting links were intact. Opening it started no new jobs or scans. The evidence, parser output, audit and report files matched their original hashes.

Use a short extraction folder on Windows. An extraction test under a long directory name reached the Windows path limit on a bundled Hayabusa rule. Extraction to a shorter folder succeeded. All 6,561 packaged files matched the ZIP.

## Windows preview 0.2.10 · 2026-12-21

The Windows build used Vamparser 0.4.0. All 78 standard Rust tests, 17 interface tests and seven additional engine, workflow and report tests passed. The release ZIP was extracted into an empty folder for the following checks.

| Case | Jobs | Events | Checks |
| --- | ---: | ---: | --- |
| Generated Registry and browser collection | 6 | 47 | Local network date, gateway link, Edge search term, Firefox bookmark and download. The report linked the download and service leads. |
| Public [WMI repository](https://github.com/mandiant/flare-wmi/tree/b0a5a094ff9ca7d7a1c4fc711dc00c74dec4b6b1/python-cim/tests/repos/win7/deleted-instance), [NTFS log](https://github.com/Sootmark/ntfslog/tree/main/tests/fixtures/go-ntfs) and [Security log](https://github.com/omerbenamram/evtx/blob/master/samples/security.evtx) | 3 | 4,396 | One WMI job covered five files. Both bindings appeared in Connections. The HTML report included the command consumer, its filter and its action. All 2,261 original Security events retained their source links. |

For both cases, SQLite integrity checks, event references and output hashes passed. Each case reopened with five complete steps, its original jobs and saved matches. Event explorer found a saved search, a bookmark, a WMI consumer and an NTFS log sequence number. No automatic scans started.

Rechecking a copy of the previous training case retained both match IDs and all three linked events. The generated remote session test matched two Security records, including a privilege event recorded one second before its logon. Records from a different computer, source log, provider, account, session or outside the time limit were excluded.

## Windows preview 0.2.9 · 2026-12-21

The packaged desktop app ran with Vamparser 0.3.0 and 33 built-in rules. The standard suites passed 75 Rust and 17 interface tests. Seven additional tests covered installed engines, rule folders, parser jobs, saved matches and report generation.

In a new training case, two generated hives and a synthetic Defender record produced four jobs and 35 events, including Shimcache from SYSTEM. No rule scan started during parsing. Running **Analyze evidence** found two leads. The service lead linked both the ImagePath value and the service configuration. The Defender lead linked its detection record. The HTML report showed both leads and their supporting details.

Reopening that case restored all five completed steps, the event list, saved matches and report. No jobs or scans restarted. Repeating the built-in scan added zero duplicate leads.

In a separate case, four public hives from [Regipy](https://github.com/mkorman90/regipy/tree/master/regipy_tests/data) and [Registry.Test](https://github.com/EricZimmerman/Registry/blob/master/Registry.Test/Hives/NTUSER.DAT), six companion logs and a [Defender record](https://github.com/jklepsercyber/defender-detectionhistory-parser) produced 153,371 events across six jobs. All 11 input hashes stayed unchanged. The six saved Remote Desktop targets appeared separately from logons. All 27 partial shell and file dialog paths carried a warning.

For both cases, each event resolved to a row in the recorded parser table. The output database hashes matched the job audits and SQLite integrity checks passed. Two of the public hives had gaps before the first available transaction. A third had pending writes and no logs. Recovery warnings describe these limits.

## Earlier Windows collection

Validated on 2026-09-02 against a read-only copy of the Opportunist Windows
forensic collection.

The collection contained 1,964 files (784,558,002 bytes), including 182
Prefetch files, 100 EVTX logs, registry hives, `$MFT`, `$J`, LNK files, and Jump
Lists.

The investigation regression test completed this chain:

1. Created a new VampHunt case and its case folders.
2. Inventoried the collection without assuming which tool collected it.
3. Detected valid Prefetch artifacts from their content and file context.
4. Hashed every Prefetch source and wrote a case-scoped source manifest.
5. Verified the bundled Vamparser executable against its approved SHA-256.
6. Parsed the collection directory into a case-scoped SQLite database.
7. Normalized parser records into the VampHunt event and entity tables.
8. Opened the exact original `prefetch_data` source row from a timeline event.
9. Created and confirmed a finding linked to that supporting event.
10. Generated an HTML report containing the finding and source reference.

The investigation workflow test passed. A second coverage test ran every distinct
verified parser discovered in the collection and passed in 75.35 seconds. Timing
is not a benchmark and will vary with storage, collection size, and antivirus
scanning.

The broader test caught a false positive where a registry transaction log named
`NTUSER.DAT.LOG1` was offered as a hive. Discovery now rejects `.LOG1`, `.LOG2`,
`.blf`, and `.regtrans-ms` files as primary registry hives.

The detection workflow was revalidated on 2026-09-03. The 29-rule local pack
retained 46 evidence-backed leads from the parsed collection, and the complete
four-layer result contained 98 reviewable leads. Every local lead resolved to at
least one exact parser source row. Synthetic fixtures also exercised all six EVTX
correlation types, suspicious Registry and shortcut records, named NTFS streams,
bulk document-extension changes, and SRUM network-to-execution linkage.

The real collection is not stored in Git. To repeat the test locally:

```powershell
$env:VAMPHUNT_TEST_CORPUS = "D:\Copied-Evidence"
$env:VAMPHUNT_TEST_VAMPARSER = "C:\Path\To\vamparser.exe"
cargo test --manifest-path src-tauri/Cargo.toml --locked workflow_tests::real_collection_reaches_an_evidence_backed_report -- --ignored --nocapture
cargo test --manifest-path src-tauri/Cargo.toml --locked workflow_tests::real_collection_runs_every_discovered_parser -- --ignored --nocapture
```

The parser executable must match the SHA-256 pinned by VampHunt. The test
creates its case under the Windows temporary directory and removes it on success.


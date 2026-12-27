# VampHunt v0.7.0 — Script Lab terminal and rule review

### ![][terminal] Script Lab

- Added an interactive terminal for **PowerShell, Bash and Zsh**. Each session keeps your current folder, variables and functions between commands.
- Added familiar paths for disk images and collected folders. In Script Lab, `C:\Windows\Temp` points to the selected Windows evidence. Linux paths such as `/var/log` work the same way. You can change the root folder and Windows drive letter.
- Added command history and tab completion for commands and paths.
- Added shell suggestions based on the operating system detected in the evidence.

### ![][eye] Rule matches

- Moved match details into a side panel. The new **Inspect match** button opens the evidence alongside the results, with arrows to move between matches on the page.
- Added **Reviewed** and **False positive** labels that stay with the case, along with filters for review status, rule source and engine.
- Added links to supporting events. **Add to finding** puts the match and its linked events in the current draft.

### ![][events] Event explorer

- Added options to sort, move and resize columns, and to jump to a page or UTC time.
- Added search highlighting and a right-click menu for copying values and filtering them in or out.
- Improved CSV exports to include every matching event in the selected sort order.

### ![][disk] Image explorer

- Added Back and Forward buttons and a right-click menu to copy a full path or open a folder in **Script Lab**.
- Added support for selecting and copying a range of bytes in **Hex** view.
- Added a choice of UTF-8, UTF-16, Western and Arabic encodings for text previews.

### ![][network] Connections

- Added **Focus on this branch** to isolate one item and its direct connections on the map.
- Linked connections to their supporting events, with a search option for connections without a direct link.

### ![][case] Parser jobs

- Added a progress bar, elapsed time and an estimate of the time left for each batch.
- Grouped attempts by parser and added event counts and guidance for common errors.
- Added a single button to retry all failed jobs without rerunning successful ones.

### ![][workspace] Workspace

- Added a collapsible sidebar that keeps the navigation icons visible and clickable.
- Improved how VampHunt restores a case on the same PC. It now remembers the last tab, filters, selected match, map layout, image location and drafts for scripts and findings.

### ![][fixes] Fixes

- Fixed a bug that made selected text invisible in the Script Lab editor.
- Fixed the missing hand cursor on **Apply filter** and other buttons.

[eye]: docs/release-icons/eye.svg
[network]: docs/release-icons/network.svg
[workspace]: docs/release-icons/workspace.svg

# VampHunt v0.6.0 — Script Lab

You can now run your own scripts against a collected folder or a disk image before importing it. This release also makes Windows event logs easier to search and includes **Vamparser 0.24.0**.

### ![][terminal] Script Lab

- Open **Tools → Script Lab**. Pick a folder or an image volume, then write a script in PowerShell 7, Bash, Zsh or Python. Start with **Count files** or **Search text** under **Templates**.
- Read Windows event logs, Registry hives and Apple property lists directly. Check saved rule matches from a script or use read-only SQL to search case events and connections.
- See which files the script couldn't read, export results to CSV or add a row to your finding notes. Open **History** to reuse a script.

Scripts run in a temporary Linux VM with read-only access to the selected evidence and no network connection. The runtime comes with VampHunt. Enable **Windows Hypervisor Platform** and CPU virtualization to run scripts. SQL works without the VM.

### ![][inspect] Event explorer

- Search Windows logs for command lines, PowerShell script text, IP addresses, ports, DNS queries and file hashes. This also works in existing cases with the saved event data.
- Records now group timestamps, processes, accounts, connections and file paths. Expand **Source and original fields** to check the values as they were recorded.

### ![][events] Windows artifacts

- **Prefetch** now shows earlier runs on the timeline alongside the most recent one.
- **Sysmon** events now show DNS queries, network connections, loaded modules, Registry changes and file creation or deletion.
- **PowerShell** script blocks (event 4104) now show the script text and path when available.
- **Amcache** links a file to its program when the ID matches a single entry.
- **Shortcuts and Jump Lists** show arguments and working folders. Jump Lists also show pinned items when recorded.

### ![][folder] Linux, macOS and browser artifacts

- Linux records group login details, running processes and container activity. Socket records now label the local and peer ports separately.
- macOS records group app permissions, startup items and file activity. Trash records show where **Put Back** would restore a file when that path is available.
- Browser downloads show the destination, final URL, referrer and bytes received when recorded.
- In Script Lab, use the templates to find Linux authentication logs, including rotated copies, or read macOS property lists in XML or binary format.

### ![][fixes] Fixes

- Fixed the order of events recorded in different time zones or fractions of a second apart.
- Repeated imports now keep separate audit records and preserve any existing `evidence-import.json` file.

### ![][updates] Installing the update

**Already using VampHunt?** Open **Updates → Check for updates**, then choose **Download** and **Restart and update**.

**First install?** Extract `VampHunt-v0.6.0-windows-x64.zip` into a writable folder and run `VampHunt.exe`.

[terminal]: docs/release-icons/terminal.svg

# VampHunt v0.5.0

Open a disk image in **Evidence** and browse it before deciding what to import. VampHunt now reads Windows, Linux and macOS collections with Vamparser 0.23.0.

### ![][disk] Disk images

- Open VMware, Hyper-V, E01, Ex01 and raw images. For a snapshot, keep its parent disks and segments together.
- Browse NTFS, FAT, exFAT, ext, HFS+ and unencrypted APFS volumes. Inspect NTFS streams and compressed files.
- **Compact import** saves parser inputs and their companion files. In **Rule matches**, select **Also scan** to check the remaining eligible files on the original disk with YARA-X. Scans start when you click **Analyze evidence**.

### ![][explorer] Image explorer

- Search across volumes, bookmark a file, calculate its SHA-256 or save a copy.
- Switch between text and hex, jump to a byte offset or preview a supported image. Drag the divider above the preview to resize it. Double-click to reset it.

### ![][recovery] File recovery

- Review deleted entries and look for files in unallocated space. When the filesystem still records a fragmented file, the audit log shows where its pieces came from.
- Reused blocks are flagged. Recovered files stay separate from live files, and reports show what was recovered or skipped.

### ![][sources] Windows, Linux and macOS

- **Windows** adds more Registry activity, scheduled tasks, Defender records, browser history and NTFS file history.
- **Linux** adds journals, authentication and audit logs, shell history, startup entries, saved processes and Docker activity.
- **macOS** adds Unified Logs, FSEvents, launch items, app permissions, browser activity, network history, Spotlight and Trash records.
- The built-in collection now has 78 correlation rules, up from 29. Open a match to review the supporting records.

### ![][upgrade] Installing the update

**Existing users** can open **Updates**, choose **Check for updates**, then **Download** and **Restart and update**. VampHunt upgrades the previous bundled parser automatically. Reopening an investigation keeps saved results. Use **Parse discovered** when you want to process new evidence.

**New users** should extract `VampHunt-v0.5.0-windows-x64.zip` into a writable folder and run `VampHunt.exe`. Keep original disk images separately from case backups.

[disk]: docs/release-icons/disk.svg
[explorer]: docs/release-icons/inspect.svg
[recovery]: docs/release-icons/recover.svg
[sources]: docs/release-icons/events.svg
[upgrade]: docs/release-icons/updates.svg

# VampHunt v0.2.7

Already using VampHunt? Open **Updates**, select **Check for updates**, then **Download** and **Restart and update**. For a new installation, extract `VampHunt-v0.2.7-windows-x64.zip` and run `VampHunt.exe`.

### ![][inspect] Rule match details

- Open **Inspect matched source** to see why a rule matched and which records it used. Saved matches work without another scan.
- Registry matches show the hive, key path, value name and value data separately. You can copy each field or the full set of details.
- Switch to **Raw JSON** for the original engine output. Large records still open in parts.

### ![][report] HTML reports

- Reports now include the evidence behind each selected match, along with linked events and source references when available.
- Search by rule, path or evidence text. Filter by severity or expand all matches to review them together.
- Generate a new report to use the new layout. Existing reports stay unchanged.

### ![][print] Printing and sharing

- **Print report** includes every match you exported, even when a search or filter hides some on screen.
- To leave results out of the file, change your selection in **Build report** before exporting. Check the saved paths, usernames and raw output before sharing.

### ![][fixes] Fixes

- Rules without a severity rating now appear under **Unknown** and can be included in reports.
- Generating two HTML reports in the same second now saves both files.

[inspect]: docs/release-icons/inspect.svg
[report]: docs/release-icons/report.svg
[print]: docs/release-icons/print.svg
[fixes]: docs/release-icons/fixes.svg

# VampHunt v0.2.6

Download `VampHunt-v0.2.6-windows-x64.zip` for Windows, extract the folder and run `VampHunt.exe`. The ZIP includes Vamparser, the scan engines and a starter set of rules.

### ![][scan] Rule matches

- **Rule matches** now scans the copy you imported in **Evidence**. Hover over **Analyze evidence** to see the full path. If you haven’t imported anything yet, select **Go to Evidence**.
- **Check OS** identifies Windows, Linux, macOS or a mix without starting a scan.
- **Auto** skips YARA rules marked for other systems. If the evidence is mixed or unclear, VampHunt runs the full set. You can also choose **All YARA rules**.
- Fixed a bug that showed Hayabusa as missing when it was already installed.

### ![][case] Case progress

- Reopen a saved case where you left off, even with the original drive disconnected. Reopening a case won’t run any jobs or scans.
- A failed parser job keeps **Connections** locked on a new case. A failed retry won’t erase earlier progress.
- VampHunt asks before closing and warns you if a job is still running.

### ![][events] Large cases

- You can switch tabs while parsers run, rules scan files or the **Connections** map loads.
- In **Event explorer**, you can stop a slow search without losing the last page of results. Text size and row spacing are saved.
- Search all saved rule matches and review 25 at a time.

### ![][folder] Custom rule folders

- Put rules in a folder such as `rules\ELK-Yara`. Search for `ELK-Yara` to see matches from that folder and its subfolders.
- If two copies of a YARA rule match the same file, one result lists both sources. Different rules with the same ID stay separate.

### ![][intel] Rule sources and known vulnerabilities

- Update YARA Forge Core, Elastic Security and Signature Base’s exploit rules from **Updates**. Volexity and ReversingLabs are optional.
- Search CISA’s Known Exploited Vulnerabilities catalog by product or CVE. A **CISA KEV** label means a rule mentions a listed vulnerability. You still need to check the evidence for signs of exploitation.

### ![][updates] App updates and Vamparser

- With **Auto check** on, VampHunt checks GitHub once a day while it’s open and again after a version change. You choose when to install updates.
- VampHunt verifies the download before you restart, then restores your case, tab and filters.
- If Vamparser is missing, download it from GitHub, select a local copy or restore it offline.

### ![][time] Timestamps

The app and new HTML reports show `2026-10-06 09:52:41 UTC`. Hover for the full timestamp. Evidence and CSV exports keep their original precision.

[case]: docs/release-icons/case.svg
[events]: docs/release-icons/events.svg
[scan]: docs/release-icons/scan.svg
[folder]: docs/release-icons/folder.svg
[intel]: docs/release-icons/intel.svg
[updates]: docs/release-icons/updates.svg
[time]: docs/release-icons/time.svg

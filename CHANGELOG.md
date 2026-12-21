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

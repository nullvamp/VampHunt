# Case format

VampHunt works with an existing DFIR Tools AIO case or creates an independent investigation directory using the same evidence/output split.

```text
<case-id>/
├── EVIDENCE/       Collected source material; never modified
├── OUTPUT/         Original output produced by external tools
├── PROCESSED/      Native parser databases and normalized records
├── DATABASE/       Investigation index and relationships
├── REPORTS/        Analyst-approved exports
├── AUDIT/          Job records, hashes, warnings and review history
└── case.json       Case identity and settings
```

For a folder import, VampHunt copies the selected files into a new evidence directory. Selecting an existing collection inside the case reuses that directory.

For a disk image, VampHunt opens the original read-only and stages the extraction in a temporary directory. A completed import adds a new `EVIDENCE/Disk-<timestamp>` directory. Each volume has its own numbered folder. Parsers and file rules read these files. The original image is never moved or added to the backup by the disk reader.

`AUDIT/Disk-<timestamp>.json` identifies the source image, SHA-256, physical and virtual size, partition offsets, filesystems and coverage. The matching `.files.jsonl` file records extracted paths and hashes, along with skipped entries and their reasons. Directory names in the saved inventory are relative to the case so they remain usable after a restore.

For multi-file images, `sha256` identifies the selected file and `source_bytes` is the total size of all input files. Each item in `parts` contains a relative filename, its role, byte count and SHA-256. For E01 and Ex01, `verification.media_sha256` covers the decoded disk. `embedded_match` is true when the stored acquisition hashes agree and null when none are available. `acquisition_errors` counts sectors reported unreadable at acquisition. A verification failure stops the import before it changes the saved inventory. Older case summaries can omit both `parts` and `verification`.

The optional `artifacts_only` flag identifies a compact import. The
`deferred_files` count covers other readable live files within YARA-X's
2 GiB file limit. Missing fields in older cases default to false and zero.
The optional original disk scan checks every file in `parts` before
reading the deferred files. It stages up to 2,048 files or 256 MiB at a
time, with larger individual files handled alone. A match on the disk
records the selected image, its hash, the file path and the file hash in
`image_source`. The saved case and any backups retain these results.
Keep the original image set for later inspection or rescanning.

NTFS named streams are saved as regular files under `Streams`. Their
`stream` records link the copies to the original files. When available,
`recovery.fragments` lists each recovered run's starting file offset,
volume offset and length in bytes. Add the volume start to obtain the
corresponding offset on the virtual disk.

Each volume's `recovery` summary records the options used, recovered file count, metadata-only count, unique free bytes, scan files, signature matches saved and any incomplete search. Older summaries open with both options off. Reopening a case reads the saved inventory.

- `Recovered/Volume-NN/Record-…` keeps candidate deleted files apart from active paths. The audit record preserves the source name, filesystem record number and first block offset when known. Resident data has no separate block offset. A FAT reconstruction can include guessed blocks.
- `Unallocated/Volume-NN/*.vhfree` contains consecutive free blocks in 8 MiB steps with up to 64 KiB of overlap. Overlap helps YARA find strings across boundaries. Rules run per file. Conditions that span larger gaps or depend on file size can behave differently from a whole-disk scan. These files are excluded from parser and OS detection.
- `Carved/Volume-NN` contains candidates up to 32 MiB each from a single contiguous free region. The reader checks PNG chunks and CRCs, JPEG markers, GIF and BMP structure, WebP, WAV and AVI headers, PDF endings, ZIP directory offsets and SQLite page counts. It does not render files or expand archives.

In the audit records, volume offsets are relative to the start of that partition. Disk offsets refer to the virtual disk, after combining segments and snapshot layers. The free-byte count excludes repeated bytes. The extracted size includes all saved copies.

After import, analysis leaves the evidence files unchanged. Parser output, events, reports and audit records belong in the other case directories.


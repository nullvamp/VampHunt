# Script Lab compatibility checklist

Keep evidence read-only and run scripts inside the isolated VM. Test with sample evidence and check that the source hashes stay the same.

- [x] Include the runtime in the portable executable. Verify first use and offline repair with a clean Windows profile.
- [x] Open, highlight, save and run `.zsh` files. Check Zsh array indexing and glob qualifiers.
- [x] Read EVTX, registry hives and XML and binary property lists directly. Document the [offline tools](SCRIPT_LAB.md#offline-files).
- [x] Warn about common unavailable commands, suggest alternatives and retain the selected interpreter's diagnostics.
- [x] Distinguish a failing pipeline from a valid empty search. Test missing commands before `wc -l` and native failures in PowerShell.
- [x] Identify inaccessible paths and deliberate exclusions separately. Show volume errors and keep the full access log in AUDIT.
- [x] Exercise collected folders, disk images, inaccessible entries, Unicode, spaces, long output, write protection and isolation.

## Running the checks

Run `node --test tests/scriptLab.test.mjs` for the editor model and `cargo test --manifest-path src-tauri/Cargo.toml --lib disk_image::browser::lab` for the reader. On Windows x64 with Windows Hypervisor Platform enabled, set `LAB_APP` to the extracted executable and run `node --test tests/scriptLab.integration.mjs`. The tests use temporary folders for denied access, file locks, junctions and runtime repair.

Two optional fixture folders enable the remaining tests. Use copies of synthetic test data.

- `LAB_SAMPLES` contains `Security.evtx` with first event ID 4688, `NTUSER.DAT` with a single Software root subkey and `Test.plist` with an Example integer of 42.
- `LAB_IMAGES` contains `ntfs.raw` with an accessible MFT, `ext4.vmdk` with the hello.txt sample, `apfs.raw` and `hfsplus.raw` with 7 and 12 live files, and `Recovery.dd` with four matching authentication records and two deleted entries.

For the desktop smoke test, open a sample E01, run a saved Zsh script, export CSV, inspect a row and restore the script from History. Stop a running script and run SQL. Confirm the source hash is unchanged and the case evidence folder is empty.

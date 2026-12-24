# Preparing a Windows release

Keep the package, lockfile, Cargo and Tauri versions aligned. Build the
[Script Lab runtime](SCRIPT_LAB.md#building-the-runtime) with
`python scripts/lab/build.py` before compiling VampHunt. Keep that archive
in `src-tauri/target/script-lab` or point `VAMPHUNT_SCRIPT_LAB_PACK` at
its absolute path. Windows builds embed it in the executable. Build with
`npm run tauri -- build --no-bundle` on Windows, then run
`powershell -File scripts\prepare-release.ps1` on the signing workstation.
The script expects a Windows CurrentUser DPAPI-protected Tauri signing key
at `%LOCALAPPDATA%\VampHunt\Signing\release.key.dpapi`. Keep the private key
off GitHub. The matching public verification key is in `src-tauri/release.pub`.

Packaging verifies the embedded runtime against the compiled manifest and
checks that the executable fits the 192 MiB limit in existing updaters.
Use `-LocalTest -OutputDirectory <empty-folder>` for an unsigned test package.
Extract the ZIP, set `LAB_APP` to the extracted executable and run
`node --test tests/scriptLab.integration.mjs`. Use the signed build for publication.

The script prepares local files under `src-tauri/target/release-assets/v<version>`.
Publish the portable ZIP, `VampHunt.exe`, `VampHunt.exe.sig`, and
`SHA256SUMS.txt` together as a stable release tagged `v<version>` on
`nullvamp/VampHunt`. VampHunt checks GitHub Releases for newer stable versions.
The ZIP is for first-time installs. Extract it into an empty folder and
check that it contains only `VampHunt.exe`, `vamparser.exe` and `rules/`
at the top level.

The updater verifies the standalone EXE using the detached signature.
This signature is separate from Windows Authenticode. The executable has no
Authenticode certificate.

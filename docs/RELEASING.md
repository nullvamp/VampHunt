# Preparing a Windows release

Keep the package, lockfile, Cargo and Tauri versions aligned. Build with
`npm run tauri -- build --no-bundle` on Windows, then run
`powershell -File scripts\prepare-release.ps1` on the signing workstation.
The script expects a Windows CurrentUser DPAPI-protected Tauri signing key
at `%LOCALAPPDATA%\VampHunt\Signing\release.key.dpapi`. Keep the private key
off GitHub. The matching public verification key is in `src-tauri/release.pub`.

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

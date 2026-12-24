use chrono::Utc;
use rayon::iter::{ParallelBridge, ParallelIterator};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{BufReader, BufWriter, Read, Write},
    path::{Component, Path, PathBuf},
};
use walkdir::WalkDir;

const DIRECTORY_SAMPLE_LIMIT: usize = 10_000;

#[derive(Clone, Serialize, Deserialize)]
pub struct EvidenceInventory {
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub(crate) disk_image: Option<crate::disk_image::Summary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) linux_context: Vec<crate::linux_context::Summary>,
    #[serde(skip)]
    pub(crate) capture: crate::linux_context::Capture,
    #[serde(default)]
    pub(crate) profile: crate::platform::EvidenceProfile,
    pub(crate) files: u64,
    pub(crate) bytes: u64,
    has_readable_evidence: bool,
    pub(crate) detected: BTreeMap<String, u64>,
    pub(crate) artifacts: Vec<DiscoveredArtifact>,
    pub(crate) truncated: bool,
    pub(crate) unreadable: u64,
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    save_warning: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DiscoveredArtifact {
    pub(crate) path: String,
    pub(crate) kind: String,
    pub(crate) parser: String,
    pub(crate) size: u64,
    pub(crate) confidence: String,
}

#[derive(Serialize)]
pub struct EvidenceImport {
    pub(crate) path: String,
    files: u64,
    bytes: u64,
    manifest: String,
    reused: bool,
}

fn source_modified(file: &Path) -> Option<String> {
    let time = file.metadata().ok()?.modified().ok()?;
    Some(
        chrono::DateTime::<Utc>::from(time)
            .format("%Y-%m-%d %H:%M:%S%.6f UTC")
            .to_string(),
    )
}

fn copy_and_hash(source: &Path, destination: &Path) -> Result<(u64, String), String> {
    let input =
        fs::File::open(source).map_err(|e| format!("Could not read {}: {e}", source.display()))?;
    let output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
        .map_err(|e| format!("Could not create {}: {e}", destination.display()))?;
    let mut reader = BufReader::with_capacity(1024 * 1024, input);
    let mut writer = BufWriter::with_capacity(1024 * 1024, output);
    let mut hash = Sha256::new();
    let mut bytes = 0u64;
    let mut buffer = vec![0u8; 1024 * 1024];
    loop {
        let read = reader.read(&mut buffer).map_err(|e| e.to_string())?;
        if read == 0 {
            break;
        }
        writer
            .write_all(&buffer[..read])
            .map_err(|e| e.to_string())?;
        hash.update(&buffer[..read]);
        bytes += read as u64;
    }
    writer.flush().map_err(|e| e.to_string())?;
    Ok((bytes, format!("{:x}", hash.finalize())))
}

// Publish only complete files. A path in EVIDENCE can already belong to the
// collection, even if it has the same name as our own import manifest.
fn publish_manifest(path: &Path, bytes: &[u8]) -> std::io::Result<bool> {
    if path.try_exists()? {
        return Ok(false);
    }
    let parent = path
        .parent()
        .ok_or_else(|| std::io::Error::other("Missing manifest directory"))?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    match file.persist_noclobber(path) {
        Ok(_) => Ok(true),
        Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e.error),
    }
}

fn save_import_manifest(
    destination: &Path,
    audit: &Path,
    imported: chrono::DateTime<Utc>,
    bytes: &[u8],
) -> Result<PathBuf, String> {
    let local = destination.join("evidence-import.json");
    let saved_local = publish_manifest(&local, bytes)
        .map_err(|e| format!("Could not save the import manifest: {e}"))?;
    // Restore reads audit records in filename order. Keep simultaneous imports
    // distinct and sortable, including when the system clock repeats a tick.
    let stamp = imported.format("%Y%m%d-%H%M%S_%9f");
    for n in 0..1000 {
        let path = audit.join(format!("evidence-import-{stamp}-{n:03}.json"));
        if publish_manifest(&path, bytes)
            .map_err(|e| format!("Could not save the import audit record: {e}"))?
        {
            return Ok(if saved_local { local } else { path });
        }
    }
    Err("Could not reserve a unique import audit filename.".into())
}

// Keep only the known Mac suffix when the analyst selects a startup file
// or its containing directory. Never copy files outside the selection.
fn mac_import_prefix(dir: &Path) -> Option<PathBuf> {
    if let Some(trash) = dir.ancestors().find(|p| mac_trash(p)) {
        let depth = if trash.ends_with(".Trash") {
            if trash.parent().is_some_and(|h| {
                h.ends_with("var/root") || h.parent().is_some_and(|p| p.ends_with("Users"))
            }) {
                3
            } else {
                1
            }
        } else {
            2
        };
        return Some(
            dir.strip_prefix(trash.ancestors().nth(depth)?)
                .ok()?
                .to_path_buf(),
        );
    }
    if let Some(store) = dir.ancestors().find(|p| p.ends_with(".Spotlight-V100")) {
        return Some(dir.strip_prefix(store.parent()?).ok()?.to_path_buf());
    }
    // Preserve account and session context on a single-file import.
    let home = if [".ssh", ".bash_sessions", ".zsh_sessions"]
        .iter()
        .any(|v| dir.ends_with(v))
    {
        dir.parent()?
    } else {
        dir
    };
    if home.parent().is_some_and(|d| d.ends_with("Users")) || home.ends_with("var/root") {
        return Some(
            dir.strip_prefix(home.ancestors().nth(2)?)
                .ok()?
                .to_path_buf(),
        );
    }
    if dir.ends_with("Users") {
        return Some(PathBuf::from("Users"));
    }
    for suffix in [
        "private/var/db/dhcpclient/leases",
        "var/db/dhcpclient/leases",
        "private/var/networkd/db",
        "private/var/networkd",
        "var/networkd/db",
        "var/networkd",
        "private/etc/ssh/sshd_config.d",
        "private/etc/ssh",
        "private/etc/sudoers.d",
        "private/etc",
        "private/var/log",
    ] {
        if dir.ends_with(suffix) {
            return Some(PathBuf::from(suffix));
        }
    }
    if let Some(lib) = dir.ancestors().find(|p| {
        p.ends_with("Library")
            && p.parent().is_some_and(|h| {
                h.ends_with("var/root") || h.parent().is_some_and(|p| p.ends_with("Users"))
            })
    }) {
        return Some(
            dir.strip_prefix(lib.ancestors().nth(3)?)
                .ok()?
                .to_path_buf(),
        );
    }
    if let Some(lib) = dir.ancestors().find(|p| p.ends_with("Library")) {
        let rel = dir.strip_prefix(lib).ok()?;
        if [
            "Safari",
            "Application Support",
            "Containers/com.apple.Safari",
        ]
        .iter()
        .any(|p| rel.starts_with(p))
        {
            return Some(PathBuf::from("Library").join(rel));
        }
    }
    for suffix in [
        "Library/Preferences/SystemConfiguration",
        "Library/Receipts",
        "Library/Logs/DiagnosticReports",
        "var/db/receipts",
        "var/log",
        "var/protected/xprotect/db",
        "var/protected/xprotect",
        "var/db/SystemPolicyConfiguration",
        "Library/LaunchAgents",
        "Library/LaunchDaemons",
        "Library/Preferences",
        "Library/Application Support/com.apple.backgroundtaskmanagementagent",
        "var/db/com.apple.backgroundtaskmanagement",
        "var/db/com.apple.xpc.launchd",
        "Library",
    ] {
        if !dir.ends_with(suffix) {
            continue;
        }
        let mut prefix = PathBuf::from(suffix);
        if suffix.starts_with("Library") {
            let parent = dir.ancestors().nth(prefix.components().count())?;
            if parent.parent().is_some_and(|p| p.ends_with("Users")) {
                prefix = PathBuf::from("Users")
                    .join(parent.file_name()?)
                    .join(prefix);
            } else if parent.ends_with("var/root") {
                prefix = PathBuf::from("var/root").join(prefix)
            } else if parent.ends_with("System") {
                prefix = PathBuf::from("System").join(prefix)
            }
        }
        return Some(prefix);
    }
    if let Some(apps) = dir.ancestors().find(|p| p.ends_with("Applications")) {
        let base = apps.parent()?;
        let parent = if base.parent().is_some_and(|v| v.ends_with("Users")) {
            base.ancestors().nth(2)?
        } else {
            base
        };
        return Some(dir.strip_prefix(parent).ok()?.to_owned());
    }
    for leaf in ["LaunchAgents", "LaunchDaemons", "com.apple.xpc.launchd"] {
        if dir.ends_with(leaf) {
            return Some(PathBuf::from(leaf));
        }
    }
    None
}

#[cfg(test)]
pub(crate) fn import_evidence_blocking(
    case_path: String,
    source_path: String,
) -> Result<EvidenceImport, String> {
    import_with_progress(case_path, source_path, Default::default(), |_| {})
}

fn import_with_progress(
    case_path: String,
    source_path: String,
    recovery: crate::disk_image::Options,
    progress: impl Fn(crate::disk_image::Progress),
) -> Result<EvidenceImport, String> {
    let case = Path::new(case_path.trim())
        .canonicalize()
        .map_err(|_| "Open a valid case first.".to_string())?;
    if !case.join("case.json").is_file() {
        return Err("Open a valid VampHunt case first.".into());
    }
    let evidence = case
        .join("EVIDENCE")
        .canonicalize()
        .map_err(|_| "The case EVIDENCE folder is unavailable.".to_string())?;
    let source = Path::new(source_path.trim())
        .canonicalize()
        .map_err(|_| "Select an existing evidence file or directory.".to_string())?;
    if source.starts_with(&case) && !source.starts_with(&evidence) {
        return Err("Only files already inside EVIDENCE may be used from this case.".into());
    }
    if source.is_file() {
        let ext = crate::disk_image::extension(&source);
        if crate::disk_image::supported(&ext) {
            let info = crate::disk_image::import(&case, &evidence, &source, recovery, progress)
                .map_err(|e| e.to_string())?;
            let manifest = case.join("AUDIT").join(format!("{}.json", info.directory));
            return Ok(EvidenceImport {
                path: crate::paths::display(&evidence.join(&info.directory)),
                files: info.files,
                bytes: info.bytes,
                reused: false,
                manifest: crate::paths::display(&manifest),
            });
        }
        if matches!(ext.as_bytes(), [b'e', b'0'..=b'9', b'0'..=b'9'] | [b'e', b'x', b'0'..=b'9', b'0'..=b'9']) {
            return Err("Select the first .E01 or .Ex01 file. VampHunt finds the remaining segments in that folder.".into());
        }
        if matches!(ext.as_str(),"qcow"|"qcow2"|"dmg"|"vdi"|"aff"|"aff4"|"iso"){
            return Err("Unsupported disk format. Select a VMDK, VHD, VHDX, E01, Ex01, raw image or extracted folder.".into())
        }
    }
    if source.starts_with(&evidence) {
        return Ok(EvidenceImport {
            path: crate::paths::display(&source),
            files: 0,
            bytes: 0,
            manifest: String::new(),
            reused: true,
        });
    }
    let audit = audit_directory(&case)?;
    let base = source
        .file_name()
        .and_then(|v| v.to_str())
        .filter(|v| !v.is_empty())
        .unwrap_or("evidence")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '-'
            }
        })
        .collect::<String>();
    let destination = evidence.join(format!("{}-{}", base, Utc::now().format("%Y%m%d-%H%M%S")));
    fs::create_dir(&destination)
        .map_err(|e| format!("Could not create the evidence import folder: {e}"))?;
    let mut records = Vec::new();
    let mut files = 0u64;
    let mut bytes = 0u64;
    let copy_result = (|| -> Result<(), String> {
        if source.is_file() {
            let name = source
                .file_name()
                .ok_or("The evidence filename is invalid.")?;
            let mut relative = PathBuf::from(name);
            if let Some(dir) = source.parent() {
                if browser_extra(&source, &read_header(&source).map_err(|e| e.to_string())?)
                    .is_some()
                    || dir.ancestors().any(mac_trash)
                    || mac_file_activity(&source, &read_header(&source).map_err(|e| e.to_string())?)
                        .is_some()
                    || mac_access_file(&source).is_some()
                    || mac_network_file(&source, &read_header(&source).map_err(|e| e.to_string())?)
                        .is_some()
                    || mac_app_file(&source, &read_header(&source).map_err(|e| e.to_string())?)
                        .is_some()
                    || startup_plist(dir, &name.to_string_lossy()).is_some()
                    || matches!(
                        name.to_str(),
                        Some(
                            "History"
                                | "History.db"
                                | "Downloads.plist"
                                | "places.sqlite"
                                | "com.apple.LaunchServices.QuarantineEventsV2"
                                | "knowledgeC.db"
                        )
                    )
                    || matches!(
                        name.to_str(),
                        Some("com.apple.loginitems.plist" | "com.apple.loginwindow.plist")
                    )
                    || source.extension().is_some_and(|s| s == "btm")
                {
                    if let Some(prefix) = mac_import_prefix(dir) {
                        relative = prefix.join(name)
                    }
                }
            }
            let target = destination.join(&relative);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            let (size, sha256) = copy_and_hash(&source, &target)?;
            files = 1;
            bytes = size;
            records.push(
                serde_json::json!({"path":relative.to_string_lossy(),"source_modified_utc":source_modified(&source),"bytes":size,"sha256":sha256}),
            );
            if let Some(kind) =
                artifact_type(&target, &read_header(&target).map_err(|e| e.to_string())?)
            {
                let mut companions = companion_names(parser_for(kind), name);
                if kind == "Mac package receipts" {
                    let ext = if source.extension().is_some_and(|e| e == "bom") {
                        "plist"
                    } else {
                        "bom"
                    };
                    companions.push(Path::new(name).with_extension(ext).into_os_string());
                }
                for sibling in companions {
                    let side = source.with_file_name(&sibling);
                    match side.symlink_metadata() {
                        Ok(m) if m.is_file() && !m.is_symlink() => {}
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                        _ => return Err("An adjacent log or journal cannot be read safely.".into()),
                    }
                    let sibling_path = relative.with_file_name(&sibling);
                    let (size, sha256) = copy_and_hash(&side, &destination.join(&sibling_path))?;
                    files += 1;
                    bytes += size;
                    records.push(serde_json::json!({"path":sibling_path.to_string_lossy(),"bytes":size,"sha256":sha256}));
                }
            }
        } else {
            // Keep the Mac bundle name when the analyst selects the bundle itself.
            // Otherwise the timestamped import folder would lose its format and companions.
            let prefix = if source.extension().is_some_and(|s| s == "logarchive")
                || source.ends_with(".fseventsd")
            {
                PathBuf::from(source.file_name().ok_or("Invalid archive name")?)
            } else if let Some(prefix) = mac_import_prefix(&source) {
                prefix
            } else if source.ends_with("var/db") {
                PathBuf::from("var/db")
            } else if source.ends_with("var/db/diagnostics") {
                PathBuf::from("var/db/diagnostics")
            } else {
                PathBuf::new()
            };
            for entry in WalkDir::new(&source).follow_links(false) {
                let entry = entry.map_err(|e| e.to_string())?;
                let relative = entry
                    .path()
                    .strip_prefix(&source)
                    .map_err(|_| "Evidence path escaped its source.".to_string())?;
                if relative.as_os_str().is_empty() {
                    continue;
                }
                let relative = prefix.join(relative);
                let target: PathBuf = destination.join(&relative);
                if entry.file_type().is_symlink() {
                    continue;
                } else if entry.file_type().is_dir() {
                    fs::create_dir_all(&target).map_err(|e| e.to_string())?
                } else if entry.file_type().is_file() {
                    if let Some(parent) = target.parent() {
                        fs::create_dir_all(parent).map_err(|e| e.to_string())?
                    }
                    let (size, sha256) = copy_and_hash(entry.path(), &target)?;
                    files += 1;
                    bytes += size;
                    records.push(serde_json::json!({"path":relative.display().to_string(),"source_modified_utc":source_modified(entry.path()),"bytes":size,"sha256":sha256}));
                }
            }
        }
        Ok(())
    })();
    if let Err(error) = copy_result {
        return Err(format!("Evidence import stopped after {files} files. The incomplete copy remains at {} for review. {error}",destination.display()));
    }
    let imported = Utc::now();
    let record = serde_json::json!({
        "source": source,
        "destination": destination,
        "imported_utc": imported.to_rfc3339(),
        "files": files,
        "bytes": bytes,
        "items": records,
    });
    let data = serde_json::to_vec_pretty(&record).map_err(|e| e.to_string())?;
    let manifest = save_import_manifest(&destination, &audit, imported, &data)?;
    Ok(EvidenceImport {
        path: crate::paths::display(&destination),
        files,
        bytes,
        manifest: crate::paths::display(&manifest),
        reused: false,
    })
}

#[tauri::command]
pub async fn import_evidence(
    webview: tauri::Webview,
    on_progress: Option<tauri::ipc::JavaScriptChannelId>,
    recovery: Option<crate::disk_image::Options>,
    case_path: String,
    source_path: String,
) -> Result<EvidenceImport, String> {
    let progress = on_progress.map(|id| id.channel_on::<_, crate::disk_image::Progress>(webview));
    tauri::async_runtime::spawn_blocking(move || {
        import_with_progress(case_path, source_path, recovery.unwrap_or_default(), |message| {
            if let Some(channel) = &progress { let _ = channel.send(message); }
        })
    })
        .await
        .map_err(|e| format!("Evidence import stopped unexpectedly: {e}"))?
}

pub(crate) fn read_header(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut file = fs::File::open(path)?;
    let mut buffer = [0_u8; 512];
    let count = file.read(&mut buffer)?;
    // A Linux account database can start with a lengthy comment or group.
    // Read beyond the usual signature only for these four text formats.
    if count == buffer.len() && path.file_name().is_some_and(|name| {
        ["passwd", "group", "hostname", "os-release"]
            .iter()
            .any(|candidate| name.eq_ignore_ascii_case(candidate))
    }) {
        let mut header = buffer.to_vec();
        file.take(64 * 1024 - count as u64).read_to_end(&mut header)?;
        return Ok(header);
    }
    Ok(buffer[..count].to_vec())
}

fn has_prefix(bytes: &[u8], offset: usize, signature: &[u8]) -> bool {
    bytes.get(offset..offset.saturating_add(signature.len())) == Some(signature)
}

const WMI_FILES: [&str; 4] = ["INDEX.BTR", "MAPPING1.MAP", "MAPPING2.MAP", "MAPPING3.MAP"];

pub(crate) fn companion_names(parser: &str, name: &std::ffi::OsStr) -> Vec<std::ffi::OsString> {
    if parser == "macos-files" {
        if !name.eq_ignore_ascii_case("store.db") && !name.eq_ignore_ascii_case(".store.db") {
            return Vec::new();
        }
        return [1, 2, 4, 5]
            .into_iter()
            .flat_map(|n| {
                ["header", "offsets", "data"]
                    .into_iter()
                    .map(move |ext| format!("dbStr-{n}.map.{ext}").into())
            })
            .collect();
    }
    if parser == "macos-network" && name != "netusage.sqlite" {
        return Vec::new();
    }
    if parser == "macos-apps" && !matches!(name.to_str(), Some("TCC.db" | "XPdb" | "ExecPolicy")) {
        return vec![];
    }
    if parser == "macos-web" && name == "Downloads.plist" {
        return Vec::new();
    }
    if parser == "windows-search" && name.eq_ignore_ascii_case("Windows.edb") {
        return Vec::new();
    }
    if parser == "wmi" {
        return WMI_FILES.iter().map(std::ffi::OsString::from).collect();
    }
    companion_suffixes(parser)
        .iter()
        .map(|ext| {
            let mut file = name.to_os_string();
            file.push(ext);
            file
        })
        .collect()
}

pub(crate) fn wmi_repository(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|n| n.eq_ignore_ascii_case("OBJECTS.DATA"))
        && path.with_file_name(WMI_FILES[0]).is_file()
        && WMI_FILES[1..]
            .iter()
            .any(|m| path.with_file_name(m).is_file())
}

pub(crate) fn ntfs_journal(name: &str, header: &[u8]) -> bool {
    matches!(name, "$logfile" | "logfile" | "$logfile.bin")
        && (header.starts_with(b"RSTR") || header.starts_with(b"CHKD"))
}

pub(crate) fn companion_suffixes(parser: &str) -> &'static [&'static str] {
    match parser {
        "browser-history" | "macos-apps" | "macos-web" | "macos-network" => &["-wal", "-journal"],
        "timeline" | "windows-search" => &["-wal"],
        "registry" | "amcache" | "shimcache-hive" => &[".LOG1", ".LOG2"],
        _ => &[],
    }
}

pub(crate) fn defender_header(header: &[u8]) -> bool {
    header.starts_with(&[8, 0, 0, 0, 8, 0, 0, 0])
        && has_prefix(header, 16, &[16, 0, 0, 0, 30, 0, 0, 0])
        && has_prefix(header, 44, &[21, 0, 0, 0])
        && has_prefix(header, 48, b"M\0a\0g\0i\0c\0.\0V\0e\0r\0s\0i\0o\0n\0:\0")
}

pub(crate) fn task_header(header: &[u8]) -> bool {
    if !header.contains(&b'<') {
        return false;
    }
    let prefix: String = header
        .iter()
        .filter(|b| **b != 0)
        .map(|b| char::from(*b))
        .collect();
    prefix.contains("http://schemas.microsoft.com/windows/2004/02/mit/task")
        && (prefix.contains("<Task") || prefix.contains(":Task"))
}

pub(crate) fn history_name(path: &Path) -> bool {
    let name = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    name == "consolehost_history.txt"
        || (name.ends_with("_history.txt")
            && path
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|p| p.eq_ignore_ascii_case("PSReadLine")))
}

pub(crate) fn activity_store(name: &str, header: &[u8]) -> Option<&'static str> {
    match name {
        "windows.edb" if has_prefix(header, 4, &[0xef, 0xcd, 0xab, 0x89]) => Some("Windows Search"),
        "windows.db" if header.starts_with(b"SQLite format 3\0") => Some("Windows Search"),
        "activitiescache.db" if header.starts_with(b"SQLite format 3\0") => {
            Some("Windows Timeline")
        }
        "pcaapplaunchdic.txt" | "pcageneraldb0.txt" | "pcageneraldb1.txt" | "report.wer" => {
            let text = String::from_utf8_lossy(header)
                .replace('\0', "")
                .to_ascii_lowercase();
            if name == "report.wer" {
                (text.contains("eventtype=") || text.contains("version="))
                    .then_some("Windows Error Reporting")
            } else {
                text.contains('|')
                    .then_some("Program Compatibility Assistant")
            }
        }
        _ => None,
    }
}

// Accept numbered and date-based rotations. Do not queue arbitrary files
// just because "auth.log" appears somewhere in the name.
fn log_name(name: &str, base: &str) -> bool {
    let Some(rest) = name.strip_suffix(".gz").unwrap_or(name).strip_prefix(base) else {
        return false;
    };
    rest.is_empty()
        || rest.strip_prefix(['.', '-']).is_some_and(|s| {
            !s.is_empty()
                && s.bytes().all(|c| c.is_ascii_digit() || c == b'-')
                && s.as_bytes()[0].is_ascii_digit()
        })
}

// Use the inventory's exact recognition rules for the single-row Parse
// action and the batch runner. Never follow links or leave this directory.
pub(crate) fn audit_rotations(file: &Path) -> Result<Vec<PathBuf>, String> {
    let parent = file.parent().ok_or("Missing audit directory")?;
    let mut paths = Vec::new();
    for entry in fs::read_dir(parent).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if path == file
            || !log_name(&name, "audit.log")
            || !entry.file_type().map_err(|e| e.to_string())?.is_file()
        {
            continue;
        }
        let header =
            read_header(&path).map_err(|e| format!("Cannot read audit rotation {name}: {e}"))?;
        if linux_artifact(&path, &name, &header) == Some("Linux audit log") {
            paths.push(path);
        }
    }
    paths.sort();
    Ok(paths)
}

fn cron_location(dir: &Path, name: &str) -> bool {
    let system = dir.ends_with("etc/cron.d");
    if name == "crontab" && dir.ends_with("etc") {
        return true;
    }
    let spool = dir.ends_with("var/spool/cron")
        || dir.ends_with("var/spool/cron/crontabs")
        || dir.ends_with("var/cron/tabs");
    if !system && !spool {
        return false;
    }
    !name.starts_with('.')
        && ![
            ".old",
            ".orig",
            ".bak",
            ".save",
            ".swp",
            ".tmp",
            ".dpkg-dist",
            ".dpkg-old",
        ]
        .iter()
        .any(|ext| name.ends_with(ext))
        && name.bytes().all(|c| {
            c.is_ascii_alphanumeric() || c == b'_' || c == b'-' || (spool && b".$@".contains(&c))
        })
}

fn unit_location(dir: &Path, name: &str, header: &str) -> bool {
    let dropin = name.ends_with(".conf")
        && dir
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.ends_with(".service.d") || n.ends_with(".timer.d"));
    if !dropin && !name.ends_with(".service") && !name.ends_with(".timer") {
        return false;
    }
    dir.ancestors()
        .any(|p| p.ends_with("systemd/system") || p.ends_with("systemd/user"))
        || header
            .lines()
            .any(|s| matches!(s.trim(), "[Service]" | "[Timer]"))
}

fn decimal(s: &str) -> bool {
    s.parse::<u32>().is_ok_and(|n| n.to_string() == s)
}
pub(crate) fn process_input(root: &Path, path: &Path) -> bool {
    let Ok(relative) = path.strip_prefix(root) else {
        return false;
    };
    let rel = relative.to_string_lossy().replace('\\', "/");
    match rel.split('/').collect::<Vec<_>>().as_slice() {
        ["net", "tcp" | "tcp6" | "udp" | "udp6"] => true,
        [p, "status" | "stat" | "exe" | "cgroup"] => *p != "0" && decimal(p),
        [p, "fd", fd] => *p != "0" && decimal(p) && decimal(fd),
        _ => false,
    }
}

fn process_root(path: &Path) -> Option<&Path> {
    let parent = path.parent()?;
    let root = if parent.ends_with("fd") {
        parent.parent()?.parent()?
    } else {
        parent.parent()?
    };
    (root.ends_with("proc") && !parent.ends_with("net") && process_input(root, path))
        .then_some(root)
}

// Emit a single job per snapshot even when a host has thousands of processes.
fn group_processes(root: &Path, result: &mut EvidenceInventory) {
    if !result.detected.contains_key("Linux process snapshot") {
        return;
    }
    let mut groups = BTreeMap::<String, (u64, bool)>::new();
    result.artifacts.retain(|a| {
        if a.parser != "linux-processes" {
            return true;
        }
        let path = Path::new(&a.path);
        if let Some(p) = process_root(path).filter(|p| p.starts_with(root)) {
            let group = groups.entry(crate::paths::display(p)).or_default();
            group.0 += a.size;
            group.1 |= path.ends_with("status") || path.ends_with("stat");
        }
        false
    });
    result.detected.remove("Linux process snapshot");
    for (path, (size, active)) in groups {
        if !active {
            continue;
        }
        let kind = "Linux process snapshot".to_string();
        *result.detected.entry(kind.clone()).or_default() += 1;
        result.artifacts.push(DiscoveredArtifact {
            path,
            kind,
            parser: "linux-processes".into(),
            size,
            confidence: "filename".into(),
        });
    }
}

fn container_artifact(dir: &Path, name: &str, gzip: bool) -> Option<&'static str> {
    let full_id = |id: &str| id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit());
    if !gzip
        && (name == "docker-inspect.json"
            || (matches!(name, "config.v2.json" | "hostconfig.json")
                && dir
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(full_id)))
    {
        return Some("Docker configuration");
    }
    if let Some((id, _)) = name.split_once("-json.log") {
        if full_id(id) && log_name(name, &format!("{id}-json.log")) {
            return Some("Docker log");
        }
    }
    if log_name(name, "ctr.log")
        && dir.ends_with("userdata")
        && dir.parent().is_some_and(|d| {
            d.file_name().and_then(|n| n.to_str()).is_some_and(full_id)
                && d.parent().is_some_and(|p| {
                    p.ends_with("overlay-containers") || p.ends_with("vfs-containers")
                })
        })
    {
        return Some("Podman log");
    }
    let (base, _) = name.rsplit_once(".log")?;
    if !log_name(name, &format!("{base}.log")) {
        return None;
    }
    let pod = decimal(base)
        && dir.parent().is_some_and(|parent| {
            parent.parent().is_some_and(|p| p.ends_with("var/log/pods"))
                && parent
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s.split('_').count() == 3)
        });
    let container = dir.ends_with("var/log/containers")
        && base
            .rsplit_once('-')
            .is_some_and(|(label, id)| full_id(id) && label.split('_').count() == 3);
    (pod || container).then_some("Kubernetes log")
}

fn fs_journal(name: &str) -> bool {
    let name = name.strip_suffix(".gz").unwrap_or(name);
    let name = name.strip_prefix("fsevents-").unwrap_or(name);
    (name.len() == 16 && name.bytes().all(|b| b.is_ascii_hexdigit())) || name.ends_with(".fsevents")
}

// Match the file families Vamparser may read, including the clocks and format strings.
pub(crate) fn mac_activity_input(root: &Path, path: &Path, parser: &str) -> bool {
    let Ok(rel) = path.strip_prefix(root) else {
        return false;
    };
    let Some(name) = rel.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if parser == "macos-apps" {
        return rel.components().count() == 1
            && root.ends_with("var/db/receipts")
            && !name.starts_with('.')
            && (name.ends_with(".plist") || name.ends_with(".bom"));
    }
    if matches!(parser, "macos-web" | "browser-history") {
        if rel.components().count() != 1 || name.starts_with('.') {
            return false;
        }
        return if root.ends_with("Local Storage/leveldb") {
            name.ends_with(".log") || name.ends_with(".ldb")
        } else if root.ends_with("Cache") || root.ends_with("Cache_Data") {
            name.ends_with("_0")
        } else {
            root.ancestors()
                .any(|p| p.ends_with("App.InFocus") || p.ends_with("App.WebUsage"))
        };
    }
    if parser == "macos-startup" {
        return rel.components().count() == 1 && startup_plist(root, name).is_some();
    }
    if parser == "macos-fsevents" {
        return rel.components().count() == 1 && fs_journal(name);
    }
    let raw = root.ends_with("var/db");
    let inside = if raw {
        rel.strip_prefix("diagnostics")
            .or_else(|_| rel.strip_prefix("uuidtext"))
            .ok()
    } else {
        Some(rel)
    };
    let Some(dir) = inside.and_then(Path::parent).and_then(Path::to_str) else {
        return false;
    };
    if !raw || rel.starts_with("diagnostics") {
        if name.ends_with(".tracev3")
            && matches!(
                dir,
                "" | "Persist" | "Signpost" | "Special" | "HighVolume" | "LiveData"
            )
        {
            return true;
        }
        if dir == "timesync" && name.ends_with(".timesync") {
            return true;
        }
    }
    let hex = |s: &str, n| s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit());
    (!raw || rel.starts_with("uuidtext"))
        && ((dir == "dsc" && hex(name, 32)) || (hex(dir, 2) && hex(name, 30)))
}

fn group_mac_activity(root: &Path, inv: &mut EvidenceInventory) {
    let mut grouped = BTreeMap::<(String, String), DiscoveredArtifact>::new();
    inv.artifacts.retain(|a| {
        if a.kind == "Mac Trash" {
            let key = (a.parser.clone(), a.path.clone());
            grouped
                .entry(key)
                .and_modify(|t| t.size += a.size)
                .or_insert_with(|| a.clone());
            return false;
        }
        if !matches!(
            a.kind.as_str(),
            "Mac Unified Logs"
                | "Mac package receipts"
                | "Mac web folder"
                | "Browser storage folder"
                | "Mac filesystem activity"
                | "Mac launch agents"
                | "Mac launch daemons"
                | "Mac launch overrides"
        ) {
            return true;
        }
        let path = Path::new(&a.path);
        let Some(parent) = path.parent() else {
            return true;
        };
        let folder = if matches!(
            a.parser.as_str(),
            "macos-startup" | "macos-web" | "macos-apps" | "browser-history"
        ) {
            parent
        } else if a.parser == "macos-fsevents" {
            if !parent.ends_with(".fseventsd") {
                return true;
            }
            parent
        } else {
            let Some(base) = parent
                .ancestors()
                .take_while(|p| p.starts_with(root))
                .find(|p| {
                    p.extension().is_some_and(|s| s == "logarchive")
                        || p.ends_with("var/db")
                        || (*p == root && p.ends_with("diagnostics"))
                })
            else {
                return true;
            };
            base
        };
        if !folder.starts_with(root) || !mac_activity_input(folder, path, &a.parser) {
            return true;
        }
        let key = (a.parser.clone(), crate::paths::display(folder));
        let item = grouped
            .entry(key.clone())
            .or_insert_with(|| DiscoveredArtifact {
                path: key.1,
                size: 0,
                ..a.clone()
            });
        item.size += a.size;
        false
    });
    let trash = grouped.values().filter(|a| a.kind == "Mac Trash").count();
    if trash > 0 {
        inv.detected.insert("Mac Trash".into(), trash as u64);
    }
    inv.artifacts.extend(grouped.into_values());
}

fn startup_plist(dir: &Path, name: &str) -> Option<&'static str> {
    if !name.ends_with(".plist") || name.starts_with("._") {
        return None;
    }
    if dir.ends_with("LaunchAgents") {
        Some("Mac launch agents")
    } else if dir.ends_with("LaunchDaemons") {
        Some("Mac launch daemons")
    } else if dir.ends_with("com.apple.xpc.launchd")
        && (name == "disabled.plist"
            || name
                .strip_prefix("disabled.")
                .and_then(|s| s.strip_suffix(".plist"))
                .is_some_and(|s| s.parse::<u32>().is_ok()))
    {
        Some("Mac launch overrides")
    } else {
        None
    }
}

fn browser_extra(path: &Path, header: &[u8]) -> Option<&'static str> {
    let dir = path.parent()?;
    let name = path.file_name()?.to_str()?;
    let sqlite = header.starts_with(b"SQLite format 3\0");
    let mac = dir.ancestors().any(|p| p.ends_with("Library"));
    let stream = dir
        .ancestors()
        .any(|p| p.ends_with("App.InFocus") || p.ends_with("App.WebUsage"));
    if stream
        && !dir.ancestors().any(|a| a.ends_with("tombstone"))
        && (header.starts_with(b"SEGB") || header.get(52..56) == Some(b"SEGB"))
    {
        return Some("Mac web folder");
    }
    if (sqlite && name == "sync.db" && dir.ends_with("Biome/sync"))
        || (name == "Cookies.binarycookies" && header.starts_with(b"cook"))
        || (name == "LastSession.plist"
            && dir.ends_with("Safari")
            && (header.starts_with(b"bplist00") || header.windows(6).any(|w| w == b"<plist")))
        || (sqlite
            && name == "Cache.db"
            && dir
                .ancestors()
                .any(|p| p.ends_with("com.apple.Safari") || p.ends_with("Safari")))
    {
        return Some("Mac browser context");
    }
    if (name.ends_with("_0")
        && (dir.ends_with("Cache_Data") || dir.ends_with("Cache"))
        && header.starts_with(&0xfcfb6d1ba7725c30u64.to_le_bytes()))
        || (dir.ends_with("Local Storage/leveldb")
            && (name.ends_with(".ldb") || name.ends_with(".log")))
    {
        return Some(if mac {
            "Mac web folder"
        } else {
            "Browser storage folder"
        });
    }
    if (sqlite && matches!(name, "Cookies" | "cookies.sqlite" | "webappsstore.sqlite"))
        || (header.starts_with(b"SNSS")
            && (name.starts_with("Session_")
                || name.starts_with("Tabs_")
                || matches!(
                    name,
                    "Current Session" | "Last Session" | "Current Tabs" | "Last Tabs"
                )))
        || (header.starts_with(b"mozLz40\0")
            && matches!(
                name,
                "sessionstore.jsonlz4" | "recovery.jsonlz4" | "previous.jsonlz4"
            ))
        || (name == "sessionstore.js" && header.starts_with(b"{"))
    {
        return Some(if mac {
            "Mac browser context"
        } else {
            "Browser context"
        });
    }
    None
}

fn mac_access_file(path: &Path) -> Option<&'static str> {
    let file = path.file_name()?.to_str()?;
    let dir = path.parent()?;
    let session = dir.ends_with(".zsh_sessions") || dir.ends_with(".bash_sessions");
    let home = if session || dir.ends_with(".ssh") {
        dir.parent()?
    } else {
        dir
    };
    let user = home.parent().is_some_and(|d| d.ends_with("Users")) || home.ends_with("var/root");
    if session {
        let (stem, ext) = file.rsplit_once('.')?;
        return (matches!(ext, "session" | "history" | "historynew")
            && !stem.is_empty()
            && stem.len() <= 128
            && stem
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)))
        .then_some("Mac Terminal session");
    }
    if user && dir.ends_with(".ssh") {
        return match file {
            "authorized_keys" | "authorized_keys2" => Some("Mac SSH authorized keys"),
            "known_hosts" | "known_hosts.old" => Some("Mac SSH known hosts"),
            _ => None,
        };
    }
    if user {
        return match file {
            ".zsh_history" | ".zhistory" | "zsh_history" | "zhistory" | ".bash_history"
            | "bash_history" | ".sh_history" => Some("Mac shell history"),
            ".zshenv" | ".zprofile" | ".zshrc" | ".zlogin" | ".zlogout" | ".profile"
            | ".bash_profile" | ".bash_login" | ".bash_logout" | ".bashrc" => {
                Some("Mac shell startup")
            }
            _ => None,
        };
    }
    if dir.ends_with("private/etc") {
        return match file {
            "sudoers" => Some("Mac sudo policy"),
            "zprofile" | "zshenv" | "zshrc" | "zlogin" | "profile" | "bashrc" => {
                Some("Mac shell startup")
            }
            _ => None,
        };
    }
    if dir.ends_with("private/etc/sudoers.d") && !file.contains('.') && !file.ends_with('~') {
        return Some("Mac sudo policy");
    }
    if (dir.ends_with("private/etc/ssh") && file == "sshd_config")
        || (dir.ends_with("private/etc/ssh/sshd_config.d") && file.ends_with(".conf"))
    {
        return Some("Mac SSH server settings");
    }
    if dir.ends_with("private/var/log")
        && (file == "system.log"
            || file.strip_prefix("system.log.").is_some_and(|s| {
                let s = s.strip_suffix(".gz").unwrap_or(s);
                !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
            }))
    {
        return Some("Mac system access log");
    }
    None
}

fn mac_app_file(path: &Path, header: &[u8]) -> Option<&'static str> {
    let name = path.file_name()?.to_str()?;
    let dir = path.parent()?;
    if dir.ends_with("var/db/receipts")
        && !name.starts_with('.')
        && (name.ends_with(".plist") || name.ends_with(".bom"))
    {
        return Some("Mac package receipts");
    }
    if header.starts_with(b"SQLite format 3\0") {
        return match name {
            "TCC.db" => Some("Mac privacy permissions"),
            "XPdb" => Some("Mac XProtect history"),
            "ExecPolicy" => Some("Mac execution policy"),
            _ => None,
        };
    }
    if name.starts_with("install.log")
        && (name == "install.log" || name.starts_with("install.log."))
        && (dir.ends_with("var/log")
            || (header.windows(11).any(|s| s == b"PackageKit:")
                || header.windows(9).any(|s| s == b"installd[")))
    {
        let ext = name
            .trim_start_matches("install.log")
            .trim_start_matches('.');
        let number = ext
            .strip_suffix(".gz")
            .or_else(|| ext.strip_suffix(".bz2"))
            .unwrap_or(ext);
        if number.bytes().all(|c| c.is_ascii_digit()) || matches!(ext, "gz" | "bz2") {
            return Some("Mac installer log");
        }
    }
    if !header.starts_with(b"bplist00") && !header.windows(6).any(|v| v == b"<plist") {
        return None;
    }
    match name {
        "InstallHistory.plist" => Some("Mac install history"),
        ".LastGKReject" => Some("Mac Gatekeeper rejection"),
        "Info.plist"
            if dir.ends_with("Contents")
                && dir.parent()?.extension().is_some_and(|v| v == "app")
                && dir.ancestors().any(|a| a.ends_with("Applications")) =>
        {
            Some("Mac application bundle")
        }
        _ if name.starts_with("XProtect_") && name.ends_with(".diag") => {
            Some("Mac XProtect diagnostic")
        }
        _ => None,
    }
}

fn mac_trash(dir: &Path) -> bool {
    dir.ends_with(".Trash")
        || (dir.parent().is_some_and(|p| p.ends_with(".Trashes"))
            && dir
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.parse::<u32>().is_ok()))
}
fn mac_file_activity(path: &Path, header: &[u8]) -> Option<&'static str> {
    let name = path.file_name()?.to_str()?;
    if (name.eq_ignore_ascii_case("store.db") || name.eq_ignore_ascii_case(".store.db"))
        && header.starts_with(b"8tsd")
    {
        return Some("Mac Spotlight index");
    }
    if !(header.starts_with(b"bplist00") || header.windows(6).any(|s| s == b"<plist")) {
        return None;
    }
    match name {
        "com.apple.spotlight.Shortcuts" | "com.apple.Spotlight.plist" => {
            Some("Mac Spotlight shortcuts")
        }
        "com.apple.finder.plist" | ".GlobalPreferences.plist" => Some("Mac Finder history"),
        "com.apple.recentitems.plist" => Some("Mac recent items"),
        _ => {
            let n = name.to_ascii_lowercase();
            let file = n.rsplit_once('.')?;
            if !matches!(file.1, "sfl2" | "sfl3" | "sfl4") {
                return None;
            }
            let per_app = path
                .parent()?
                .ends_with("com.apple.LSSharedFileList.ApplicationRecentDocuments");
            let known = file
                .0
                .strip_prefix("com.apple.lssharedfilelist.")
                .is_some_and(|category| {
                    matches!(
                        category,
                        "recentdocuments"
                            | "recentapplications"
                            | "recentservers"
                            | "recenthosts"
                            | "recentfolders"
                            | "favoriteitems"
                            | "favoritevolumes"
                            | "favoriteservers"
                    )
                });
            (per_app || known).then_some("Mac recent items")
        }
    }
}

fn mac_network_file(path: &Path, header: &[u8]) -> Option<&'static str> {
    let name = path.file_name()?.to_str()?;
    if name == "netusage.sqlite" && header.starts_with(b"SQLite format 3\0") {
        return Some("Mac network usage");
    }
    if name.to_ascii_lowercase().ends_with(".json")
        && header.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{')
    {
        let text = String::from_utf8_lossy(header);
        if [
            "\"SPUSBDataType\"",
            "\"SPUSBHostDataType\"",
            "\"SPStorageDataType\"",
        ]
        .iter()
        .any(|key| text.contains(key))
        {
            return Some("Mac USB and storage inventory");
        }
    }
    if !(header.starts_with(b"bplist00") || header.windows(6).any(|s| s == b"<plist")) {
        return None;
    }
    match name {
        "com.apple.wifi.known-networks.plist" | "com.apple.airport.preferences.plist" => {
            Some("Mac Wi-Fi history")
        }
        "NetworkInterfaces.plist" => Some("Mac network interfaces"),
        _ if path.parent()?.ends_with("var/db/dhcpclient/leases") => Some("Mac DHCP lease"),
        _ => None,
    }
}

pub(crate) fn macos_artifact(path: &Path, header: &[u8]) -> Option<&'static str> {
    if let Some(k) = mac_file_activity(path, header) {
        return Some(k);
    }
    if path.parent().is_some_and(mac_trash)
        && path.ends_with(".DS_Store")
        && header.starts_with(b"\0\0\0\x01Bud1")
    {
        return Some("Mac Trash");
    }
    if let Some(k) = mac_network_file(path, header) {
        return Some(k);
    }
    if let Some(k) = mac_access_file(path) {
        return Some(k);
    }
    if let Some(k) = mac_app_file(path, header) {
        return Some(k);
    }
    if let Some(kind @ ("Mac web folder" | "Mac browser context")) = browser_extra(path, header) {
        return Some(kind);
    }
    let name = path.file_name()?.to_str()?;
    if name.ends_with(".tracev3") && header.starts_with(&[0, 16, 0, 0]) {
        return Some("Mac Unified Logs");
    }
    if matches!(
        path.extension().and_then(|s| s.to_str()),
        Some("json" | "ndjson" | "jsonl")
    ) {
        let text = String::from_utf8_lossy(header);
        if (text.contains("\"eventType\"")
            && [
                "\"processImagePath\"",
                "\"processImageUUID\"",
                "\"machTimestamp\"",
                "\"bootUUID\"",
                "\"senderImagePath\"",
            ]
            .iter()
            .any(|k| text.contains(k)))
            || (text.contains("\"timestamp\"")
                && text.contains("\"bootUUID\"")
                && text.contains("\"machTimestamp\""))
        {
            return Some("Mac log export");
        }
    }
    if matches!(header.get(..4), Some(b"1SLD" | b"2SLD" | b"3SLD"))
        || (header.starts_with(&[31, 139])
            && fs_journal(name)
            && (path.parent().is_some_and(|p| p.ends_with(".fseventsd"))
                || name.starts_with("fsevents-")
                || name.contains(".fsevents")))
    {
        return Some("Mac filesystem activity");
    }
    if name == "utmpx"
        && header.starts_with(b"utmpx-1.00\0")
        && header.get(296..298) == Some(&[10, 0])
    {
        return Some("Mac sessions");
    }
    let dir = path.parent()?;
    if dir.ends_with("var/audit")
        && matches!(header.first(), Some(0x14 | 0x15 | 0x74 | 0x79))
        && header.len() >= 18
    {
        let date = |s: &str| s.len() == 14 && s.bytes().all(|b| b.is_ascii_digit());
        if name.split_once('.').is_some_and(|(a, b)| {
            date(a) && (date(b) || matches!(b, "not_terminated" | "crash_recovery"))
        }) {
            return Some("Mac audit trail");
        }
    }
    if name == "Downloads.plist"
        && (header.starts_with(b"bplist00") || header.windows(6).any(|w| w == b"<plist"))
        && (dir.ancestors().any(|p| p.ends_with("Safari"))
            || header.windows(15).any(|w| w == b"DownloadHistory"))
    {
        return Some("Mac Safari downloads");
    }
    if header.starts_with(b"SQLite format 3\0") {
        match name {
            "History.db"
                if dir.ancestors().any(|p| p.ends_with("Safari"))
                    || header.windows(14).any(|w| w == b"history_visits") =>
            {
                return Some("Mac Safari history")
            }
            "com.apple.LaunchServices.QuarantineEventsV2" => return Some("Mac quarantine events"),
            "knowledgeC.db" => return Some("Mac application activity"),
            "History" | "places.sqlite"
                if dir
                    .ancestors()
                    .any(|p| p.ends_with("Library/Application Support")) =>
            {
                return Some("Mac browser history")
            }
            _ => {}
        }
    }
    if let Some(kind) = startup_plist(dir, name) {
        return Some(kind);
    }
    if name.ends_with(".btm")
        && (name == "backgrounditems.btm" || name.starts_with("BackgroundItems-v"))
        && (header.starts_with(b"bplist00") || header.windows(6).any(|x| x == b"<plist"))
    {
        return Some("Mac background items");
    }
    if !name.ends_with(".plist")
        || !(header.starts_with(b"bplist00") || header.windows(6).any(|v| v == b"<plist"))
    {
        return None;
    }
    if name == "com.apple.loginitems.plist" {
        return Some("Mac login items");
    }
    if path.ends_with("System/Library/CoreServices/SystemVersion.plist") {
        if header.windows(9).any(|w| w == b"iPhone OS") {
            return None;
        }
        Some("Mac system version")
    } else if path.ends_with("Library/Preferences/SystemConfiguration/preferences.plist") {
        Some("Mac computer name")
    } else if path.ends_with("Library/Preferences/com.apple.loginwindow.plist") {
        Some("Mac login settings")
    } else if dir.ends_with("var/db/dslocal/nodes/Default/users") {
        Some("Mac local user")
    } else if dir.ends_with("var/db/dslocal/nodes/Default/groups") {
        Some("Mac local group")
    } else {
        None
    }
}

// Windows software also ships files named group, passwd and hostname.
// Match the field checks in Vamparser before offering a Linux system job.
fn linux_account_line(line: &str, group: bool) -> bool {
    fn valid_name(name: &str) -> bool {
        !name.is_empty()
            && name.len() <= 256
            && !name.chars().any(|c| c.is_control() || c.is_whitespace() || matches!(c, ':' | '/'))
    }
    let mut fields = line.trim().split(':');
    let Some(name) = fields.next() else { return false };
    let id = fields.nth(1); // Skip the password field.
    if !valid_name(name) || name.starts_with('#') || !id.is_some_and(|s| s.parse::<u32>().is_ok()) {
        return false;
    }
    let Some(next) = fields.next() else { return false };
    if group {
        fields.next().is_none() && next.split(',').filter(|s| !s.is_empty()).all(valid_name)
    } else {
        next.parse::<u32>().is_ok() && fields.count() == 3
    }
}

pub(crate) fn splunk_config(dir: &Path) -> bool {
    dir.file_name().is_some_and(|n| n.eq_ignore_ascii_case("etc"))
        && dir.parent().and_then(Path::file_name).is_some_and(|app| {
            app.eq_ignore_ascii_case("SplunkUniversalForwarder") || app.eq_ignore_ascii_case("Splunk")
        })
}

pub(crate) fn linux_release_id(text: &str) -> bool {
    text.lines().any(|line| {
        let Some(value) = line.trim_start_matches('\u{feff}').trim().strip_prefix("ID=") else {
            return false;
        };
        let value = value.trim();
        let id = ['"', '\''].into_iter()
            .find_map(|q| value.strip_prefix(q)?.strip_suffix(q))
            .unwrap_or(value);
        !id.is_empty() && id.len() <= 1024 && id.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b)
        })
    })
}

fn linux_artifact(path: &Path, name: &str, header: &[u8]) -> Option<&'static str> {
    if header.starts_with(b"LPKSHHRH") {
        return Some("Systemd journal");
    }
    if header.is_empty() {
        return None;
    }
    if process_root(path).is_some() {
        return Some("Linux process snapshot");
    }
    let gzip = header.starts_with(&[0x1f, 0x8b]);
    if ["wtmp", "btmp", "utmp", "lastlog"]
        .iter()
        .any(|n| log_name(name, n))
        && ((name.ends_with(".gz") && gzip) || (!name.ends_with(".gz") && header.contains(&0)))
    {
        return Some("Linux login records");
    }
    if log_name(name, "container.log")
        && name.ends_with(".gz") == gzip
        && path.parent().is_some_and(|dir| {
            dir.ends_with("local-logs")
                && dir
                    .parent()
                    .and_then(Path::file_name)
                    .and_then(|id| id.to_str())
                    .is_some_and(|id| id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()))
        })
    {
        return Some("Docker local log");
    }
    if name.ends_with(".gz") != gzip || (!gzip && header.contains(&0)) {
        return None;
    }
    let text = String::from_utf8_lossy(header);
    let etc = path.parent().is_some_and(|dir| dir.ends_with("etc"));
    let dir = path.parent()?;
    // Splunk stores application accounts under its own etc directory.
    if splunk_config(dir) && matches!(name, "passwd" | "group" | "hostname" | "os-release") {
        return None;
    }
    if let Some(kind) = container_artifact(dir, name, gzip) {
        return Some(kind);
    }
    if !gzip {
        match name {
            "ld.so.preload" if etc => return Some("Loader preload"),
            "modules" if dir.ends_with("proc") => return Some("Loaded modules"),
            "modules" if etc => return Some("Kernel module list"),
            _ if name.ends_with(".conf")
                && ["etc", "usr/lib", "usr/local/lib", "run"]
                    .iter()
                    .any(|p| dir.ends_with(format!("{p}/modules-load.d"))) =>
            {
                return Some("Kernel module list")
            }
            _ if name.ends_with(".desktop")
                && (dir.ends_with("etc/xdg/autostart") || dir.ends_with(".config/autostart")) =>
            {
                return Some("Desktop autostart")
            }
            "authorized_keys" | "authorized_keys2" => return Some("SSH authorized keys"),
            "sudoers" => return Some("Sudo policy"),
            _ if dir.ends_with("etc/sudoers.d") && !name.contains('.') && !name.ends_with('~') => {
                return Some("Sudo policy")
            }
            ".bashrc" | ".bash_login" | ".bash_profile" | ".profile" | ".zprofile" | ".zshrc"
            | ".zshenv" | ".zlogin" => return Some("Shell startup"),
            "profile" | "bashrc" | "bash.bashrc" if etc => return Some("Shell startup"),
            "zprofile" | "zshrc" | "zshenv" | "zlogin" if etc || dir.ends_with("etc/zsh") => {
                return Some("Shell startup")
            }
            _ if dir.ends_with("etc/profile.d") && name.ends_with(".sh") => {
                return Some("Shell startup")
            }
            _ => {}
        }
    }
    let base = name.strip_suffix(".gz").unwrap_or(name);
    if ["dpkg.log", "pacman.log", "yum.log", "dnf.rpm.log"]
        .iter()
        .any(|p| log_name(name, p))
        || (log_name(name, "history.log")
            && (dir.ends_with("apt") || text.lines().any(|s| s.starts_with("Start-Date:"))))
    {
        return Some("Linux package history");
    }
    if log_name(name, "ufw.log")
        || (etc && matches!(name, "hosts" | "resolv.conf") && !dir.ends_with("drivers/etc"))
        || (dir.ends_with("proc/net")
            && matches!(name, "tcp" | "tcp6" | "udp" | "udp6")
            && text.contains("local_address"))
    {
        return Some("Linux network records");
    }
    if name == "recently-used.xbel"
        || (name.ends_with(".trashinfo")
            && text
                .trim_start_matches('\u{feff}')
                .starts_with("[Trash Info]"))
    {
        return Some("Linux desktop files");
    }
    if log_name(name, "audit.log") && (gzip || text.contains("msg=audit(")) {
        return Some("Linux audit log");
    }
    if matches!(
        base,
        ".bash_history"
            | "bash_history"
            | ".zsh_history"
            | "zsh_history"
            | ".zhistory"
            | "zhistory"
    ) {
        return Some("Shell history");
    }
    match name {
        _ if !gzip && cron_location(dir, name) => Some("Cron schedule"),
        _ if !gzip && unit_location(dir, name, &text) => Some("Systemd unit"),
        "os-release" if linux_release_id(&text) => Some("Linux release"),
        "hostname" if etc => {
            let mut lines = text.trim_start_matches('\u{feff}').lines().map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with('#'));
            let host = lines.next()?;
            (host != "-" && host.len() <= 256 && lines.next().is_none()
                && host.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)))
                .then_some("Linux hostname")
        }
        "passwd" | "group" if text.trim_start_matches('\u{feff}').lines()
            .any(|line| linux_account_line(line, name == "group")) =>
        {
            Some(if name == "group" { "Linux groups" } else { "Linux accounts" })
        }
        _ if log_name(name, "auth.log")
            || (log_name(name, "secure")
                && (path.parent().is_some_and(|d| d.ends_with("var/log"))
                    || text.contains("sshd")
                    || text.contains("sudo:")
                    || gzip)) =>
        {
            Some("Linux authentication")
        }
        _ if (name.ends_with(".jsonl") || name.ends_with(".json") || name.ends_with(".ndjson"))
            && text.trim_start().starts_with('{')
            && (text.contains("\"__REALTIME_TIMESTAMP\"")
                || (name.starts_with("journal") && text.contains("\"_HOSTNAME\""))) =>
        {
            Some("Linux journal export")
        }
        "journal.json.gz" | "journal.jsonl.gz" | "journal.ndjson.gz" if gzip => {
            Some("Linux journal export")
        }
        _ => None,
    }
}

pub(crate) fn disk_parser_input(path:&Path,header:&[u8])->bool{
    // Preserve source context, companions and directory-level parser inputs.
    let name=path.file_name().unwrap_or_default().to_string_lossy().to_ascii_lowercase();
    artifact_type(path,header).is_some() || crate::linux_context::extra(path)
        || crate::detections::context_kind(path).is_some()
        || path.ancestors().any(mac_trash)
        || ["-wal","-shm","-journal",".log1",".log2",".regtrans-ms",".blf"].iter().any(|p|name.ends_with(p))
        || (name.starts_with("dbstr-") && name.contains(".map."))
        || matches!(name.as_str(),"mapping1.map"|"mapping2.map"|"mapping3.map"|"index.btr"|"os-release"|"hostname"|"systemversion.plist"|"fstab"|"passwd"|"group")
}

fn artifact_type(path: &Path, header: &[u8]) -> Option<&'static str> {
    let name = path.file_name()?.to_string_lossy().to_ascii_lowercase();
    let extension = path
        .extension()
        .map(|value| value.to_string_lossy().to_ascii_lowercase());
    let evtx = has_prefix(header, 0, b"ElfFile\0");
    let registry = has_prefix(header, 0, b"regf");
    let prefetch = has_prefix(header, 4, b"SCCA") || has_prefix(header, 0, b"MAM");
    let mft = has_prefix(header, 0, b"FILE");
    let lnk = has_prefix(header, 0, &[0x4c, 0, 0, 0])
        && has_prefix(
            header,
            4,
            &[
                0x01, 0x14, 0x02, 0x00, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46,
            ],
        );
    let compound_file = has_prefix(header, 0, &[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);
    let ese = has_prefix(header, 4, &[0xef, 0xcd, 0xab, 0x89]);
    let registry_transaction_log = name.ends_with(".log1")
        || name.ends_with(".log2")
        || name.ends_with(".log")
        || (registry && matches!(header.get(28..32), Some([1 | 2 | 6, 0, 0, 0])))
        || name.ends_with(".blf")
        || name.ends_with(".regtrans-ms");

    if evtx {
        Some("Event Logs")
    } else if let Some(kind) = macos_artifact(path, header) {
        Some(kind)
    } else if let Some(kind) = browser_extra(path, header) {
        Some(kind)
    } else if let Some(kind) = linux_artifact(path, &name, header) {
        Some(kind)
    } else if let Some(kind) = activity_store(&name, header) {
        Some(kind)
    } else if name == "objects.data" && !header.is_empty() {
        Some("WMI subscriptions")
    } else if ntfs_journal(&name, header) {
        Some("NTFS transaction log")
    } else if defender_header(header) {
        Some("Defender detection history")
    } else if matches!(name.as_str(), "history" | "places.sqlite")
        && header.starts_with(b"SQLite format 3\0")
    {
        Some("Browser history")
    } else if history_name(path)
        && !header.is_empty()
        && (!header.contains(&0)
            || header.starts_with(&[0xff, 0xfe])
            || header.starts_with(&[0xfe, 0xff]))
    {
        Some("PowerShell history")
    } else if task_header(header) {
        Some("Scheduled tasks")
    } else if registry && !registry_transaction_log && name == "amcache.hve" {
        Some("Amcache")
    } else if registry && !registry_transaction_log {
        Some("Registry Hives")
    } else if prefetch {
        Some("Prefetch")
    } else if lnk {
        Some("LNK")
    } else if name.ends_with(".automaticdestinations-ms") && compound_file {
        Some("Automatic Jump Lists")
    } else if name.ends_with(".customdestinations-ms") {
        Some("Custom Jump Lists")
    } else if mft && matches!(name.as_str(), "$mft" | "mft") {
        Some("MFT")
    } else if name == "$j" || (name.contains("usnjrnl") && !name.contains("$max")) {
        Some("USN Journal")
    } else if ese && name == "srudb.dat" {
        Some("SRUM")
    } else if name.starts_with("$i")
        && header.len() >= 26
        && (header.starts_with(&1u64.to_le_bytes()) || header.starts_with(&2u64.to_le_bytes()))
    {
        Some("Recycle Bin")
    } else if extension.as_deref() == Some("evtx") {
        Some("Possible Event Log")
    } else if extension.as_deref() == Some("pf") {
        Some("Possible Prefetch")
    } else {
        None
    }
}

fn parser_for(kind: &str) -> &'static str {
    match kind {
        "Mac Spotlight index"
        | "Mac Spotlight shortcuts"
        | "Mac recent items"
        | "Mac Finder history"
        | "Mac Trash" => "macos-files",
        "Mac network usage"
        | "Mac USB and storage inventory"
        | "Mac Wi-Fi history"
        | "Mac network interfaces"
        | "Mac DHCP lease" => "macos-network",
        "Mac Terminal session"
        | "Mac shell history"
        | "Mac shell startup"
        | "Mac SSH authorized keys"
        | "Mac SSH known hosts"
        | "Mac sudo policy"
        | "Mac SSH server settings"
        | "Mac system access log" => "macos-access",
        "Mac package receipts"
        | "Mac privacy permissions"
        | "Mac XProtect history"
        | "Mac execution policy"
        | "Mac installer log"
        | "Mac install history"
        | "Mac Gatekeeper rejection"
        | "Mac application bundle"
        | "Mac XProtect diagnostic" => "macos-apps",
        "Mac system version" | "Mac computer name" | "Mac login settings" => "macos-system",
        "Mac local user" | "Mac local group" => "macos-accounts",
        "Mac launch agents"
        | "Mac launch daemons"
        | "Mac launch overrides"
        | "Mac login items"
        | "Mac background items" => "macos-startup",
        "Mac Safari history"
        | "Mac Safari downloads"
        | "Mac quarantine events"
        | "Mac browser history"
        | "Mac application activity"
        | "Mac web folder"
        | "Mac browser context" => "macos-web",
        "Mac sessions" | "Mac audit trail" => "macos-logins",
        "Mac Unified Logs" | "Mac log export" => "macos-unified",
        "Mac filesystem activity" => "macos-fsevents",
        "Shell history" => "linux-history",
        "Cron schedule" => "linux-cron",
        "Systemd unit" => "linux-unit",
        "Linux release" | "Linux hostname" | "Linux accounts" | "Linux groups" => "linux-system",
        "Linux authentication" | "Linux journal export" => "linux-auth",
        "Systemd journal" => "linux-journal",
        "Linux package history" => "linux-packages",
        "Linux network records" => "linux-network",
        "Linux login records" => "linux-sessions",
        "Linux process snapshot" => "linux-processes",
        "Docker configuration" => "linux-container",
        "Docker log" | "Docker local log" | "Kubernetes log" | "Podman log" => {
            "linux-container-log"
        }
        "Loader preload" | "Kernel module list" | "Loaded modules" | "Desktop autostart" => {
            "linux-persistence"
        }
        "Sudo policy" | "SSH authorized keys" | "Shell startup" => "linux-access",
        "Linux desktop files" => "linux-files",
        "Linux audit log" => "linux-audit",
        "Event Logs" | "Possible Event Log" => "evtx",
        "Browser history" | "Browser context" | "Browser storage folder" => "browser-history",
        "Defender detection history" => "defender-history",
        "WMI subscriptions" => "wmi",
        "Windows Search" => "windows-search",
        "Windows Timeline" => "timeline",
        "Program Compatibility Assistant" => "pca",
        "Windows Error Reporting" => "wer",
        "NTFS transaction log" => "ntfs-log",
        "PowerShell history" => "powershell-history",
        "Scheduled tasks" => "scheduled-tasks",
        "Registry Hives" => "registry",
        "Amcache" => "amcache",
        "Prefetch" | "Possible Prefetch" => "prefetch",
        "LNK" => "lnk",
        "Automatic Jump Lists" | "Custom Jump Lists" => "jump-lists",
        "MFT" => "mft",
        "USN Journal" => "usn",
        "SRUM" => "srum",
        "Recycle Bin" => "recycle-bin",
        _ => "",
    }
}

// Directory jobs enumerate all matching files themselves. Preserve every
// individual job and at least one entry per batch, regardless of merge order.
fn limit_directory_examples(result: &mut EvidenceInventory, limit: usize) {
    if result.artifacts.len() <= limit {
        return;
    }
    let mut kinds = std::collections::HashSet::new();
    let mut examples = 0;
    let before = result.artifacts.len();
    result.artifacts.retain(|item| {
        let extension = Path::new(&item.path).extension().unwrap_or_default();
        let kind = match item.parser.as_str() {
            "evtx" if extension.eq_ignore_ascii_case("evtx") => "evtx",
            "prefetch" if extension.eq_ignore_ascii_case("pf") => "prefetch",
            "lnk" if extension.eq_ignore_ascii_case("lnk") => "lnk",
            "jump-lists" => "jump-lists",
            "recycle-bin" => "recycle-bin",
            "scheduled-tasks" => "scheduled-tasks",
            _ => return true,
        };
        examples += 1;
        kinds.insert(kind) || examples <= limit
    });
    result.truncated |= result.artifacts.len() != before;
}

fn merge_inventory(mut left: EvidenceInventory, right: EvidenceInventory) -> EvidenceInventory {
    left.capture.paths.extend(right.capture.paths);
    left.profile.merge(right.profile);
    left.files += right.files;
    left.bytes += right.bytes;
    left.has_readable_evidence |= right.has_readable_evidence;
    left.unreadable += right.unreadable;
    left.truncated |= right.truncated;
    for (kind, count) in right.detected {
        *left.detected.entry(kind).or_default() += count;
    }
    left.artifacts.extend(right.artifacts);
    left
}

fn empty_inventory() -> EvidenceInventory {
    EvidenceInventory {
        disk_image:None,
        linux_context: Vec::new(),
        capture: Default::default(),
        profile: Default::default(),
        files: 0,
        bytes: 0,
        has_readable_evidence: false,
        detected: BTreeMap::new(),
        artifacts: Vec::new(),
        truncated: false,
        unreadable: 0,
        save_warning: None,
    }
}

fn inventory_entry(root: &Path, entry: walkdir::DirEntry) -> EvidenceInventory {
    let mut result = empty_inventory();
    if !entry.file_type().is_file() {
        return result;
    }
    result.files = 1;
    let Ok(metadata) = entry.metadata() else {
        result.unreadable = 1;
        return result;
    };
    result.bytes = metadata.len();
    let Ok(header) = read_header(entry.path()) else {
        result.unreadable = 1;
        return result;
    };
    // An empty import still writes a manifest. Keep the inventory counts
    // intact without treating the application's own metadata as evidence.
    result.has_readable_evidence = entry.file_name() != "evidence-import.json";
    if let Ok(relative) = entry.path().strip_prefix(root) {
        if crate::disk_image::free_chunk(relative) { return result; }
        if crate::linux_context::extra(relative) {
            result
                .capture
                .paths
                .push(relative.to_string_lossy().replace('\\', "/"));
        }
        result
            .profile
            .observe_collected(entry.path(), relative, &header);
    }
    // Preserve the normal parser for files inside Trash as well as the
    // directory-level inventory, including files without a known format.
    if let Some(trash) = entry
        .path()
        .ancestors()
        .skip(1)
        .take_while(|p| p.starts_with(root))
        .find(|p| mac_trash(p))
    {
        result.artifacts.push(DiscoveredArtifact {
            path: crate::paths::display(trash),
            kind: "Mac Trash".into(),
            parser: "macos-files".into(),
            size: metadata.len(),
            confidence: "filename".into(),
        });
    }
    let Some(kind) = artifact_type(entry.path(), &header) else {
        return result;
    };
    if kind == "Mac Trash" {
        return result;
    }
    let incomplete_wmi = kind == "WMI subscriptions" && !wmi_repository(entry.path());
    let kind = if incomplete_wmi {
        "Incomplete WMI repository (needs INDEX.BTR and a mapping file)"
    } else {
        kind
    };
    *result.detected.entry(kind.to_owned()).or_default() += 1;
    result.artifacts.push(DiscoveredArtifact {
        path: crate::paths::display(entry.path()),
        kind: kind.to_owned(),
        parser: parser_for(kind).to_owned(),
        size: metadata.len(),
        confidence: if parser_for(kind) == "macos-access"
            || kind.starts_with("Possible ")
            || matches!(
                kind,
                "PowerShell history"
                    | "Linux login records"
                    | "Sudo policy"
                    | "SSH authorized keys"
                    | "Shell startup"
            )
            || incomplete_wmi
        {
            "filename"
        } else {
            "verified"
        }
        .to_owned(),
    });
    if kind == "Registry Hives"
        && entry
            .path()
            .file_name()
            .is_some_and(|name| name.eq_ignore_ascii_case("SYSTEM"))
    {
        *result.detected.entry("Shimcache".to_owned()).or_default() += 1;
        result.artifacts.push(DiscoveredArtifact {
            path: crate::paths::display(entry.path()),
            kind: "Shimcache".to_owned(),
            parser: "shimcache-hive".to_owned(),
            size: metadata.len(),
            confidence: "verified".to_owned(),
        });
    }
    result
}

pub(crate) fn inventory_evidence_blocking(case_path: String) -> Result<EvidenceInventory, String> {
    let root = Path::new(&case_path);
    if !root.is_dir() {
        return Err("Select an existing case or collection directory.".into());
    }
    let mut result = WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .par_bridge()
        .map(|entry| match entry {
            Ok(entry) => inventory_entry(root, entry),
            Err(_) => {
                let mut result = empty_inventory();
                result.unreadable = 1;
                result
            }
        })
        .reduce(empty_inventory, merge_inventory);
    group_processes(Path::new(&crate::paths::display(root)), &mut result);
    group_mac_activity(Path::new(&crate::paths::display(root)), &mut result);
    result.profile.unreadable = result.unreadable;
    result.profile.finish();
    if result.profile.system == crate::platform::System::Windows {
        // User profiles on Windows may contain OpenSSH and shell files too.
        // Preserve their original discovery behavior on a Windows collection.
        result.artifacts.retain_mut(|a| {
            let generic = match a.kind.as_str() {
                "Mac SSH authorized keys" => Some("SSH authorized keys"),
                "Mac shell history" => Some("Shell history"),
                "Mac shell startup" => Some("Shell startup"),
                "Mac SSH known hosts" => None,
                _ => return true,
            };
            if let Some(count) = result.detected.get_mut(&a.kind) {
                *count = count.saturating_sub(1)
            }
            let Some(kind) = generic else { return false };
            a.kind = kind.into();
            a.parser = parser_for(kind).into();
            *result.detected.entry(kind.into()).or_default() += 1;
            true
        });
        result.detected.retain(|_, v| *v != 0);
    }
    result.artifacts.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then_with(|| left.parser.cmp(&right.parser))
    });
    limit_directory_examples(&mut result, DIRECTORY_SAMPLE_LIMIT);
    if matches!(
        result.profile.system,
        crate::platform::System::Linux | crate::platform::System::Mixed | crate::platform::System::Unknown
    ) {
        if let Err(e) = crate::linux_context::assess(root, &mut result) {
            result.save_warning = Some(e)
        }
    }
    Ok(result)
}

// Keep discovery metadata with the case. Paths are relative so a backup can
// be restored on another machine without touching the original collection.
const INVENTORY_FILE: &str = "evidence-inventory.json";

#[derive(Serialize, Deserialize)]
struct SavedInventory {
    case_id: String,
    directory: PathBuf,
    inventory: EvidenceInventory,
}

#[derive(Serialize)]
pub struct RestoredEvidence {
    path: String,
    available: bool,
    pub(crate) inventory: Option<EvidenceInventory>,
}

impl RestoredEvidence {
    fn from_directory(directory: &Path, inventory: Option<EvidenceInventory>) -> Self {
        // Keep saved progress even when the drive is offline. Only check the
        // directory itself here. Checking individual files is an explicit action.
        let available = directory.canonicalize().is_ok_and(|path| {
            path == directory
                && fs::read_dir(path).is_ok_and(|mut entries| matches!(entries.next(), Some(Ok(_))))
        });
        Self {
            path: crate::paths::display(directory),
            available,
            inventory,
        }
    }
}

pub(crate) fn audit_directory(root: &Path) -> Result<PathBuf, String> {
    let audit = root.join("AUDIT");
    let resolved = audit.canonicalize().map_err(|e| e.to_string())?;
    if resolved != audit {
        return Err("The audit directory points outside its expected location.".into());
    }
    Ok(audit)
}

pub(crate) fn save_inventory(
    case_path: &str,
    path: &str,
    result: &EvidenceInventory,
) -> Result<(), String> {
    if !result.has_readable_evidence {
        return Ok(());
    }
    let case = crate::cases::open_case(case_path.into())?;
    let root = Path::new(&case.path)
        .canonicalize()
        .map_err(|e| e.to_string())?;
    let audit = audit_directory(&root)?;
    let directory = Path::new(path).canonicalize().map_err(|e| e.to_string())?;
    let relative = directory
        .strip_prefix(root.join("EVIDENCE"))
        .map_err(|_| "Evidence must belong to the selected case.")?;
    crate::linux_context::save(&audit, result)?;
    let mut inventory = result.clone();
    for item in &mut inventory.artifacts {
        let subpath = Path::new(&item.path)
            .strip_prefix(path)
            .map_err(|_| "Artifact is outside the selected evidence directory.")?;
        item.path = crate::paths::display(subpath);
    }
    let bytes = serde_json::to_vec(&SavedInventory {
        case_id: case.id,
        directory: relative.into(),
        inventory,
    })
    .map_err(|e| e.to_string())?;
    // Replace only after a complete write. A failed refresh preserves the
    // last successful discovery, even if the app is closed mid-write.
    let temp = audit.join(format!(
        ".inventory-{}-{}.tmp",
        std::process::id(),
        Utc::now().timestamp_micros()
    ));
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temp)
        .map_err(|e| e.to_string())?;
    let written = file.write_all(&bytes).and_then(|_| file.sync_all());
    drop(file);
    written
        .and_then(|_| fs::rename(&temp, audit.join(INVENTORY_FILE)))
        .map_err(|e| {
            let _ = fs::remove_file(&temp);
            e.to_string()
        })
}

fn relative_path(path: &Path) -> bool {
    path.components()
        .all(|part| matches!(part, Component::Normal(_)))
}

pub(crate) fn saved_context(
    case: &Path,
    directory: &Path,
    scope: &str,
) -> Result<Option<crate::linux_context::Summary>, String> {
    let cache = audit_directory(case)?.join(INVENTORY_FILE);
    if !cache.symlink_metadata().is_ok_and(|m| m.is_file()) {
        return Ok(None);
    }
    // Avoid deserializing all the artifacts on every parser job.
    #[derive(Deserialize)]
    struct Index {
        case_id: String,
        directory: PathBuf,
        inventory: Contexts,
    }
    #[derive(Deserialize)]
    struct Contexts {
        #[serde(default)]
        linux_context: Vec<crate::linux_context::Summary>,
    }
    let index: Index = serde_json::from_slice(&fs::read(cache).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    if index.inventory.linux_context.is_empty()
        || !relative_path(&index.directory)
        || case.join("EVIDENCE").join(index.directory) != directory
        || crate::cases::open_case(crate::paths::display(case))?.id != index.case_id
    {
        return Ok(None);
    }
    Ok(index
        .inventory
        .linux_context
        .into_iter()
        .find(|s| s.root == scope))
}

pub(crate) fn restore_evidence_blocking(
    case_path: String,
) -> Result<Option<RestoredEvidence>, String> {
    let case = crate::cases::open_case(case_path)?;
    let root = Path::new(&case.path)
        .canonicalize()
        .map_err(|e| e.to_string())?;
    let evidence = root.join("EVIDENCE");
    let audit = audit_directory(&root)?;
    let cache = audit.join(INVENTORY_FILE);
    if fs::symlink_metadata(&cache).is_ok_and(|m| m.is_file()) {
        let bytes = fs::read(cache).map_err(|e| e.to_string())?;
        let saved: SavedInventory = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        if saved.case_id != case.id
            || !saved.inventory.has_readable_evidence
            || !relative_path(&saved.directory)
        {
            return Err("Invalid evidence inventory for this case.".into());
        }
        let directory = evidence.join(saved.directory);
        let mut inventory = saved.inventory;
        for item in &mut inventory.artifacts {
            if !relative_path(Path::new(&item.path)) {
                return Err("Invalid artifact path in the saved inventory.".into());
            }
            item.path = crate::paths::display(&directory.join(&item.path));
        }
        return Ok(Some(RestoredEvidence::from_directory(
            &directory,
            Some(inventory),
        )));
    }

    // Older versions recorded a successful, hashed import but no artifact list.
    #[derive(Deserialize)]
    struct ImportRecord {
        files: u64,
        destination: PathBuf,
    }
    let mut imports = Vec::new();
    for entry in fs::read_dir(audit).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("evidence-import-")
            && name.ends_with(".json")
            && entry.file_type().is_ok_and(|t| t.is_file())
        {
            imports.push(entry.path());
        }
    }
    imports.sort_unstable();
    for path in imports.into_iter().rev() {
        let Ok(file) = fs::File::open(path) else {
            continue;
        };
        let Ok(record) = serde_json::from_reader::<_, ImportRecord>(BufReader::new(file)) else {
            continue;
        };
        if record.files > 0 {
            if let Some(folder) = record.destination.file_name() {
                return Ok(Some(RestoredEvidence::from_directory(
                    &evidence.join(folder),
                    None,
                )));
            }
        }
    }
    Ok(None)
}

#[tauri::command]
pub async fn restore_evidence(case_path: String) -> Result<Option<RestoredEvidence>, String> {
    tauri::async_runtime::spawn_blocking(move || restore_evidence_blocking(case_path))
        .await
        .map_err(|error| format!("Could not restore discovery results: {error}"))?
}

#[tauri::command]
pub async fn inventory_evidence(
    case_path: String,
    investigation_path: Option<String>,
) -> Result<EvidenceInventory, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut result = inventory_evidence_blocking(case_path.clone())?;
        if let Some(root) = investigation_path {
            let evidence = Path::new(&root).join("EVIDENCE");
            result.disk_image = crate::disk_image::summaries(Path::new(&root))
                .into_iter()
                .find(|s| evidence.join(&s.directory) == Path::new(&case_path));
            if let Err(error) = save_inventory(&root, &case_path, &result) {
                result.save_warning = Some(format!("Could not save the inventory: {error}"));
            }
        }
        Ok(result)
    })
    .await
    .map_err(|error| format!("Evidence discovery stopped unexpectedly: {error}"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn large_shortcut_collection_retains_all_individual_jobs_and_every_batch() {
        let mut inv = empty_inventory();
        for (parser, path) in [
            ("lnk", "a.lnk"),
            ("lnk", "b.lnk"),
            ("lnk", "c.lnk"),
            ("evtx", "Security.evtx"),
            ("browser-history", "A/History"),
            ("browser-history", "B/History"),
            ("evtx", "renamed.bin"),
            ("registry", "SYSTEM"),
            ("scheduled-tasks", "Morning"),
        ] {
            inv.artifacts.push(DiscoveredArtifact {
                parser: parser.into(),
                path: path.into(),
                kind: String::new(),
                size: 1,
                confidence: "verified".into(),
            });
        }
        limit_directory_examples(&mut inv, 2);
        assert!(inv.truncated);
        assert_eq!(inv.artifacts.len(), 8);
        assert!(!inv.artifacts.iter().any(|a| a.path == "c.lnk"));
    }

    #[test]
    fn recognizes_core_windows_artifacts() {
        assert_eq!(
            artifact_type(Path::new("History"), b"SQLite format 3\0"),
            Some("Browser history")
        );
        assert_eq!(
            artifact_type(Path::new("places.sqlite"), b"SQLite format 3\0"),
            Some("Browser history")
        );
        assert_eq!(
            artifact_type(Path::new("History-wal"), b"SQLite format 3\0"),
            None
        );
        assert_eq!(artifact_type(Path::new("History"), b"text"), None);
        assert_eq!(artifact_type(Path::new("other_history.txt"), b"text"), None);
        assert_eq!(
            artifact_type(Path::new("PSReadLine/Other_history.txt"), b"text"),
            Some("PowerShell history")
        );
        assert_eq!(
            artifact_type(Path::new("Task.xml"), b"<Task>test</Task>"),
            None
        );
        let xml = r#"<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">"#;
        let utf16 = xml
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        assert_eq!(
            artifact_type(Path::new("Update"), &utf16),
            Some("Scheduled tasks")
        );
        assert_eq!(
            artifact_type(Path::new("renamed.bin"), b"ElfFile\0"),
            Some("Event Logs")
        );
        assert_eq!(
            artifact_type(Path::new("random.dat"), b"regf"),
            Some("Registry Hives")
        );
        assert_eq!(
            artifact_type(Path::new("Amcache.hve"), b"regf"),
            Some("Amcache")
        );
        assert_eq!(artifact_type(Path::new("$MFT"), b"FILE"), Some("MFT"));
        assert_eq!(artifact_type(Path::new("NTUSER.DAT.LOG1"), b"regf"), None);
        assert_eq!(
            artifact_type(Path::new("fake.evtx"), b"not evtx"),
            Some("Possible Event Log")
        );
    }

    #[test]
    fn system_files_need_real_linux_records() {
        for (name, body) in [
            ("etc/passwd", "Sample file\n"),
            ("etc/group", "# group:x:123:name\n"),
            ("etc/group", "something:x:noid:user"),
            ("etc/passwd", "name:x:abc:0::/home:/bin/sh"),
            ("etc/hostname", "This is a comment\n"),
            ("etc/hostname", "one\ntwo\n"),
            ("etc/os-release", "PRETTY_NAME=example\n"),
            ("etc/os-release", "ID=Invalid value\n"),
        ] {
            assert_eq!(artifact_type(Path::new(name), body.as_bytes()), None, "{name}");
        }
        for (name, body) in [
            ("etc/passwd", "# accounts\nroot:x:0:0::/root:/bin/bash"),
            ("group", "users:x:10:a,b"),
            ("etc/group", "wheel:x:0:"),
            ("etc/hostname", "host-01\r\n"),
            ("etc/os-release", "ID=\"debian\"\n"),
        ] {
            let kind = artifact_type(Path::new(name), body.as_bytes()).unwrap();
            assert_eq!(parser_for(kind), "linux-system", "{name}");
        }
    }

    #[test]
    fn windows_software_etc_files_do_not_start_linux_context() {
        let root = tempfile::tempdir().unwrap();
        let etc = root.path().join("Volume-03/Program Files/SplunkUniversalForwarder/etc");
        fs::create_dir_all(&etc).unwrap();
        fs::write(root.path().join("SYSTEM"), b"regf").unwrap();
        fs::write(etc.join("group"), b"group:x:100:app\n").unwrap();
        fs::write(etc.join("passwd"), b"app:x:100:100::/app:/bin/sh").unwrap();
        fs::write(etc.join("os-release"), b"ID=example").unwrap();
        fs::write(etc.join("hostname"), b"app-host").unwrap();
        let inv = inventory_evidence_blocking(root.path().display().to_string()).unwrap();
        assert_eq!(inv.profile.system, crate::platform::System::Windows);
        assert!(inv.linux_context.is_empty());
        assert!(!inv.detected.contains_key("Linux groups"));
        assert!(!inv.artifacts.iter().any(|a| a.parser == "linux-system"));
        fs::create_dir_all(root.path().join("Volume-02/etc")).unwrap();
        fs::write(root.path().join("Volume-02/etc/os-release"), b"ID=debian").unwrap();
        fs::write(
            root.path().join("Volume-02/etc/passwd"),
            format!("#{}\nroot:x:0:0::/root:/bin/bash", "comment".repeat(120)),
        ).unwrap();
        let inv = inventory_evidence_blocking(root.path().display().to_string()).unwrap();
        assert_eq!(inv.profile.system, crate::platform::System::Mixed);
        assert!(inv.artifacts.iter().any(|a| a.kind == "Linux release"));
        assert!(inv.artifacts.iter().any(|a| a.kind == "Linux accounts"));
    }

    #[test]
    fn system_hive_offers_registry_and_shimcache_parsers() {
        let root = std::env::temp_dir().join(format!("vamphunt-system-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).unwrap();
        fs::write(root.join("SYSTEM"), b"regf").unwrap();
        let inventory = inventory_evidence_blocking(root.display().to_string()).unwrap();
        assert_eq!(inventory.profile.system, crate::platform::System::Windows);
        let mut legacy = serde_json::to_value(&inventory).unwrap();
        legacy.as_object_mut().unwrap().remove("profile");
        let restored: EvidenceInventory = serde_json::from_value(legacy).unwrap();
        assert!(restored.has_readable_evidence);
        assert_eq!(restored.profile.system, crate::platform::System::Unknown);
        assert!(inventory
            .artifacts
            .iter()
            .any(|item| item.parser == "registry"));
        assert!(inventory
            .artifacts
            .iter()
            .any(|item| item.parser == "shimcache-hive"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn manifest_alone_is_not_readable_evidence() {
        let root = std::env::temp_dir().join(format!("vamphunt-empty-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::write(root.join("evidence-import.json"), b"{}").unwrap();
        let inventory = inventory_evidence_blocking(root.display().to_string()).unwrap();
        assert_eq!(inventory.files, 1);
        assert!(!inventory.has_readable_evidence);
        fs::write(root.join("sample.bin"), b"collected data").unwrap();
        let inventory = inventory_evidence_blocking(root.display().to_string()).unwrap();
        assert!(inventory.has_readable_evidence);
        fs::remove_file(root.join("sample.bin")).unwrap();
        fs::remove_file(root.join("evidence-import.json")).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn discovery_survives_moving_a_case_and_an_empty_refresh() {
        let base = std::env::temp_dir().join(format!("vamphunt-discovery-{}", std::process::id()));
        let case =
            crate::cases::create_case(base.display().to_string(), "Saved".into(), "Analyst".into())
                .unwrap();
        assert!(restore_evidence_blocking(case.path.clone())
            .unwrap()
            .is_none());
        let evidence = Path::new(&case.path).join("EVIDENCE");
        let path = evidence.display().to_string();
        fs::write(evidence.join("SYSTEM"), b"regf").unwrap();
        let result = inventory_evidence_blocking(path.clone()).unwrap();
        save_inventory(&case.path, &path, &result).unwrap();
        save_inventory(&case.path, &path, &result).unwrap();
        fs::remove_file(evidence.join("SYSTEM")).unwrap();
        let empty = inventory_evidence_blocking(path.clone()).unwrap();
        save_inventory(&case.path, &path, &empty).unwrap();
        let moved = base.join("moved");
        fs::rename(&case.path, &moved).unwrap();
        let new_path = moved.display().to_string();
        let saved = restore_evidence_blocking(new_path.clone())
            .unwrap()
            .unwrap();
        assert_eq!(Path::new(&saved.path), moved.join("EVIDENCE"));
        assert!(!saved.available);
        let inventory = saved.inventory.unwrap();
        assert_eq!(inventory.profile.system, crate::platform::System::Windows);
        let artifacts = inventory.artifacts;
        assert_eq!(artifacts.len(), 2);
        assert_eq!(Path::new(&artifacts[0].path), moved.join("EVIDENCE/SYSTEM"));
        let file = moved.join("AUDIT").join(INVENTORY_FILE);
        let mut bad: SavedInventory = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        bad.inventory.artifacts[0].path = "../outside".into();
        fs::write(file, serde_json::to_vec(&bad).unwrap()).unwrap();
        assert!(restore_evidence_blocking(new_path).is_err());
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn importing_a_hive_preserves_logs_without_scheduling_them() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let case =
            crate::cases::create_case(dir.display().to_string(), "Logs".into(), "Test".into())
                .unwrap();
        for name in [
            "NTUSER.DAT",
            "NTUSER.DAT.LOG1",
            "NTUSER.DAT.LOG2",
            "NTUSER.DAT.LOG",
        ] {
            fs::write(dir.join(name), b"regf").unwrap();
        }
        let input = dir.join("NTUSER.DAT").display().to_string();
        let imported = import_evidence_blocking(case.path, input).unwrap();
        assert_eq!(imported.files, 3);
        let inv = inventory_evidence_blocking(imported.path).unwrap();
        assert_eq!(inv.artifacts.len(), 1);
        assert_eq!(inv.artifacts[0].parser, "registry");
        let mut header = [0; 512];
        header[..4].copy_from_slice(b"regf");
        header[28] = 6;
        assert!(artifact_type(Path::new("renamed"), &header).is_none());
        assert!(artifact_type(Path::new("SYSTEM.LOG"), b"regf").is_none());
    }

    #[test]
    fn reimport_preserves_the_first_manifest_and_verifies_every_copy() {
        let base = tempfile::tempdir().unwrap();
        let new_case = |name: &str| {
            crate::cases::create_case(
                base.path().display().to_string(),
                name.into(),
                "Analyst".into(),
            )
            .unwrap()
        };
        let source = base.path().join("source");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("sample.bin"), b"original bytes").unwrap();
        let first =
            import_evidence_blocking(new_case("First").path, source.display().to_string()).unwrap();
        let name = "evidence-import.json";
        assert_eq!(Path::new(&first.manifest), Path::new(&first.path).join(name));
        let original = fs::read(&first.manifest).unwrap();

        let case = new_case("Second");
        let second = import_evidence_blocking(case.path.clone(), first.path).unwrap();
        let copy = Path::new(&second.path);
        assert_eq!(fs::read(&first.manifest).unwrap(), original);
        assert_eq!(fs::read(copy.join(name)).unwrap(), original);
        assert_eq!(fs::read_dir(copy).unwrap().count(), 2);
        assert_eq!(second.files, 2);
        let audit = Path::new(&second.manifest);
        assert_eq!(audit.parent().unwrap(), Path::new(&case.path).join("AUDIT"));
        let record: serde_json::Value = serde_json::from_slice(&fs::read(audit).unwrap()).unwrap();
        let items = record["items"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        for name in [name, "sample.bin"] {
            let item = items.iter().find(|item| item["path"] == name).unwrap();
            let bytes = fs::read(copy.join(name)).unwrap();
            assert_eq!(item["bytes"], bytes.len() as u64);
            assert_eq!(item["sha256"], format!("{:x}", Sha256::digest(&bytes)));
        }
        let restored = restore_evidence_blocking(case.path).unwrap().unwrap();
        assert_eq!(restored.path, second.path);
        assert!(restored.available);
    }

    #[test]
    fn same_time_imports_keep_both_audits_and_existing_manifest_paths() {
        let audit = tempfile::tempdir().unwrap();
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let file = first.path().join("evidence-import.json");
        let folder = second.path().join("evidence-import.json");
        fs::write(&file, b"collected data").unwrap();
        fs::create_dir(&folder).unwrap();
        fs::write(folder.join("item"), b"nested data").unwrap();

        let time = Utc::now();
        let a = save_import_manifest(first.path(), audit.path(), time, b"first").unwrap();
        let b = save_import_manifest(second.path(), audit.path(), time, b"second").unwrap();
        assert!(a < b);
        assert_eq!(fs::read(a).unwrap(), b"first");
        assert_eq!(fs::read(b).unwrap(), b"second");
        assert_eq!(fs::read(file).unwrap(), b"collected data");
        assert_eq!(fs::read(folder.join("item")).unwrap(), b"nested data");
    }

    #[test]
    fn imports_evidence_into_case_and_records_hash() {
        let base = std::env::temp_dir().join(format!("vamphunt-import-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let summary = crate::cases::create_case(
            base.display().to_string(),
            "Legacy".into(),
            "Analyst".into(),
        )
        .unwrap();
        let case = Path::new(&summary.path);
        let source = base.join("source");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("sample.bin"), b"preserved evidence").unwrap();
        let imported =
            import_evidence_blocking(case.display().to_string(), source.display().to_string())
                .unwrap();
        assert_eq!(imported.files, 1);
        assert!(Path::new(&imported.path).join("sample.bin").is_file());
        let manifest = fs::read_to_string(imported.manifest).unwrap();
        assert!(manifest.contains("sha256"));
        assert!(manifest.contains("sample.bin"));
        assert!(
            restore_evidence_blocking(summary.path.clone())
                .unwrap()
                .unwrap()
                .available
        );
        fs::rename(case.join("EVIDENCE"), case.join("offline")).unwrap();
        let previous = restore_evidence_blocking(summary.path).unwrap().unwrap();
        assert_eq!(previous.path, imported.path);
        assert!(!previous.available);
        assert!(previous.inventory.is_none());
        fs::remove_dir_all(base).unwrap();
    }
}

//! Read-only disk imports. The desktop process owns staging, cancellation and publication.
//! Only the disposable worker interprets filesystem structures and virtual disk metadata.
pub(crate) mod browser;
mod carve;
mod extract;
mod hyperv;
mod layout;
mod recovery;
mod source;
mod vmware;
pub(crate) use recovery::Options;
#[cfg(test)]
mod tests;
use chrono::Utc;
use serde::{Deserialize, Serialize};
#[cfg(test)]
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
const FLAG: &str = "--read-disk-image";

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Summary {
    #[serde(default)]
    pub artifacts_only: bool,
    #[serde(default)]
    pub deferred_files: u64,
    pub source: String,
    #[serde(default)]
    pub parts: Vec<source::Part>,
    #[serde(default)]
    pub verification: Option<source::Verification>,
    pub sha256: String,
    pub source_bytes: u64,
    pub virtual_bytes: u64,
    pub format: String,
    pub layout: String,
    pub imported_utc: String,
    pub directory: String,
    pub files: u64,
    pub bytes: u64,
    pub volumes: Vec<Volume>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Volume {
    pub folder: String,
    pub offset: u64,
    pub size: u64,
    pub filesystem: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apfs_block: Option<u64>,
    pub files: u64,
    pub bytes: u64,
    pub skipped: u64,
    pub issue: Option<String>,
    #[serde(default)]
    pub recovery: recovery::Coverage,
}
impl Volume {
    fn reader_kind(&self) -> Result<i32> {
        match self.filesystem.as_str() {
            "NTFS" => Ok(1),
            s if s.starts_with("FAT") || s == "exFAT" => Ok(2),
            s if s.starts_with("ext") => Ok(3),
            "HFS+" | "HFSX" => Ok(4),
            "APFS" if self.apfs_block.is_some() => Ok(5),
            _ => Err(
                "No folder reader for this volume. Use Volume hex to inspect the raw bytes.".into(),
            ),
        }
    }
    fn new(number: usize, offset: u64, size: u64) -> Self {
        Self {
            folder: format!("Volume-{number:02}"),
            offset,
            size,
            filesystem: String::new(),
            label: None,
            apfs_block: None,
            files: 0,
            bytes: 0,
            skipped: 0,
            issue: None,
            recovery: Default::default(),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Request {
    #[serde(default)]
    recovery: Options,
    #[serde(default)]
    scan: Option<Vec<source::Part>>,
    source: PathBuf,
    stage: PathBuf,
    directory: String,
}
#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub(crate) struct Progress {
    stage: String,
    bytes: u64,
    total: u64,
    files: u64,
    #[serde(default)]
    checked: u64,
}
fn progress(dir: &Path, stage: &str, bytes: u64, total: u64, files: u64) -> Result<()> {
    progress_with_count(dir, stage, bytes, total, files, 0)
}
fn progress_with_count(
    dir: &Path,
    stage: &str,
    bytes: u64,
    total: u64,
    files: u64,
    checked: u64,
) -> Result<()> {
    let update = Progress {
        stage: stage.into(),
        bytes,
        total,
        files,
        checked,
    };
    // A missed status refresh must not invalidate a successful evidence read.
    let _ = fs::write(dir.join("progress.json"), serde_json::to_vec(&update)?);
    Ok(())
}

// Bound malformed directory walks by the size of the current filesystem.
// A FAT directory slot occupies 32 bytes. Retain the old allowance on small
// volumes, including those with short directory entries or resident streams.
fn directory_budget(volume_bytes: u64) -> u64 {
    (volume_bytes / 32).max(1_000_000)
}

pub fn extension(p: &Path) -> String {
    p.extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
}
pub fn supported(ext: &str) -> bool {
    matches!(
        ext,
        "vmdk" | "dd" | "raw" | "img" | "e01" | "ex01" | "vhd" | "avhd" | "vhdx" | "avhdx"
    )
}

pub(crate) fn free_chunk(path: &Path) -> bool {
    path.extension().is_some_and(|ext| ext == "vhfree")
        && path
            .ancestors()
            .nth(2)
            .and_then(Path::file_name)
            .is_some_and(|n| n == "Unallocated")
}

fn extract(request: &Request) -> Result<Summary> {
    let Request {
        recovery,
        source,
        stage,
        directory,
        scan,
    } = request;
    if !supported(&extension(source)) {
        return Err("Select a supported disk image file.".into());
    }
    progress(stage, "inspect", 0, 0, 0)?;
    let mut inputs = source::Inputs::new(source)?;
    let container = if scan.is_some() {
        inputs.preview(source)?
    } else {
        inputs.open(source, stage)?
    };
    let mut disk = layout::Disk::open(container)?;
    let parts = inputs.hash(stage)?;
    progress(stage, "extract", 0, 0, 0)?;
    if let Some(expected) = scan {
        if expected.is_empty()
            || parts.len() != expected.len()
            || !parts
                .iter()
                .zip(expected)
                .all(|(a, b)| a.name == b.name && a.bytes == b.bytes && a.sha256 == b.sha256)
        {
            return Err("The disk set no longer matches the imported hashes. No additional files were scanned.".into());
        }
    }
    let mut output = extract::Export::new(stage)?;
    output.artifacts_only = recovery.artifacts_only;
    output.scan = scan.is_some();
    let mut free_pools = std::collections::HashSet::new();
    for i in 0..disk.volumes.len() {
        let view = disk.view(i);
        let recovery_view = disk.view(i);
        let volume = &mut disk.volumes[i];
        if volume.issue.is_some() {
            continue;
        }
        output.volume(volume, view).map_err(|e| {
            format!(
                "Could not extract {} ({}): {e}",
                volume.folder, volume.filesystem
            )
        })?;
        let mut options = *recovery;
        if volume.apfs_block.is_some() && options.unallocated && !free_pools.insert(volume.offset) {
            options.unallocated = false;
        }
        recovery::run(&mut output, volume, recovery_view, options)?;
    }
    output.flush_scan()?;
    if output.files == 0 && scan.is_none() {
        if recovery.artifacts_only {
            return Err(
                "No parser inputs found. Use full import to scan all readable files.".into(),
            );
        }
        return Err("No readable files were found on the supported volumes.".into());
    }
    inputs.check_unchanged()?;
    Ok(Summary {
        artifacts_only: recovery.artifacts_only,
        deferred_files: output.deferred,
        source: crate::paths::display(source),
        source_bytes: parts.iter().map(|p| p.bytes).sum(),
        sha256: parts[0].sha256.clone(),
        parts,
        verification: inputs.verification,
        virtual_bytes: disk.size,
        format: disk.format,
        layout: disk.layout.into(),
        imported_utc: Utc::now().to_rfc3339(),
        directory: directory.clone(),
        files: output.files,
        bytes: output.bytes,
        volumes: disk.volumes,
    })
}

pub(crate) fn worker_requested() -> bool {
    if std::env::args_os().nth(1).as_deref() != Some(std::ffi::OsStr::new(FLAG)) {
        return false;
    }
    let mut line = String::new();
    if io::stdin().read_line(&mut line).is_err() {
        return true;
    }
    let Ok(req) = serde_json::from_str::<Request>(&line) else {
        return true;
    };
    if !req
        .stage
        .file_name()
        .is_some_and(|n| n.to_string_lossy().starts_with(".vh-disk-"))
        || !fs::read_dir(&req.stage).is_ok_and(|mut d| d.next().is_none())
    {
        return true;
    }
    // The parent keeps stdin open for the life of this import.
    std::thread::spawn(|| {
        let _ = io::stdin().read(&mut [0]);
        std::process::exit(1)
    });
    let result = extract(&req).map_err(|e| e.to_string());
    if let Ok(data) = serde_json::to_vec(&result) {
        let _ = fs::write(req.stage.join("result.json"), data);
    }
    true
}

static ACTIVE: Mutex<Option<Arc<AtomicBool>>> = Mutex::new(None);
struct Guard;
impl Drop for Guard {
    fn drop(&mut self) {
        if let Ok(mut a) = ACTIVE.lock() {
            *a = None
        }
    }
}
#[tauri::command]
pub fn cancel_image_import() {
    if let Ok(active) = ACTIVE.lock() {
        if let Some(flag) = active.as_ref() {
            flag.store(true, Ordering::Release)
        }
    }
}

fn worker(req: &Request, notify: impl Fn(Progress), cancel: &AtomicBool) -> Result<Summary> {
    run_worker(req, notify, cancel, |_| Err("Unexpected scan batch".into()))
}

// A scan uses one locked source set. Only files omitted from a compact
// import enter the private batch directory. The parent owns its lifetime.
pub(crate) fn scan_remaining(
    case: &Path,
    image: &Summary,
    batch: impl FnMut(&Path) -> Result<()>,
) -> Result<Summary> {
    let source = Path::new(&image.source);
    if image.parts.is_empty()
        || !source.is_absolute()
        || crate::paths::display(source).starts_with(r"\\")
        || !source.symlink_metadata().is_ok_and(|m| m.is_file())
    {
        return Err(
            "The original disk is offline. Reconnect it or scan the saved case files only.".into(),
        );
    }
    let temp = tempfile::Builder::new()
        .prefix(".vh-disk-")
        .tempdir_in(case)?;
    let request = Request {
        recovery: Options::default(),
        source: source.canonicalize()?,
        stage: temp.path().to_owned(),
        directory: image.directory.clone(),
        scan: Some(image.parts.clone()),
    };
    run_worker(&request, |_| {}, &AtomicBool::new(false), batch)
}
fn run_worker(
    req: &Request,
    notify: impl Fn(Progress),
    cancel: &AtomicBool,
    mut batch: impl FnMut(&Path) -> Result<()>,
) -> Result<Summary> {
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.arg(FLAG)
        .env("TZ", "UTC0")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000 | 0x00004000);
    }
    let mut child = cmd.spawn()?;
    let result = (|| -> Result<Summary> {
        writeln!(
            child.stdin.as_mut().ok_or("Cannot start disk reader")?,
            "{}",
            serde_json::to_string(req)?
        )?;
        let mut last = None;
        while child.try_wait()?.is_none() {
            if cancel.load(Ordering::Acquire) {
                return Err("Disk image import stopped. No files were added to the case.".into());
            }
            if req.scan.is_some() && req.stage.join("ready").is_file() {
                let data = req.stage.join("data");
                if !data.symlink_metadata()?.is_dir()
                    || data.canonicalize()?.parent() != Some(req.stage.canonicalize()?.as_path())
                {
                    return Err("Invalid temporary scan directory".into());
                }
                batch(&data)?;
                fs::remove_dir_all(&data)?;
                fs::create_dir(&data)?;
                fs::remove_file(req.stage.join("ready"))?;
            }
            if let Ok(data) = fs::read(req.stage.join("progress.json")) {
                if let Ok(msg) = serde_json::from_slice::<Progress>(&data) {
                    if last.as_ref() != Some(&msg) {
                        notify(msg.clone());
                        last = Some(msg)
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(if req.scan.is_some() {
                40
            } else {
                175
            }));
        }
        let data = fs::read(req.stage.join("result.json")).map_err(|_| {
            "The disk reader stopped unexpectedly. Check the image format and available space."
        })?;
        let summary: std::result::Result<Summary, String> = serde_json::from_slice(&data)?;
        Ok(summary?)
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

pub(super) fn import(
    case: &Path,
    evidence: &Path,
    source: &Path,
    recovery: Options,
    notify: impl Fn(Progress),
) -> Result<Summary> {
    let cancel = Arc::new(AtomicBool::new(false));
    {
        let mut a = ACTIVE
            .lock()
            .map_err(|_| "Cannot start disk image import.")?;
        if a.is_some() {
            return Err("A disk image import is already running.".into());
        }
        *a = Some(cancel.clone());
    }
    let _guard = Guard;
    import_using(
        case,
        evidence,
        source,
        recovery,
        |req| worker(req, notify, &cancel),
        &cancel,
    )
}

fn import_using(
    case: &Path,
    evidence: &Path,
    source: &Path,
    recovery: Options,
    run: impl FnOnce(&Request) -> Result<Summary>,
    cancel: &AtomicBool,
) -> Result<Summary> {
    let audit = crate::evidence::audit_directory(case)?;
    if evidence != case.join("EVIDENCE") {
        return Err("The case evidence folder has been redirected.".into());
    }
    let temp = tempfile::Builder::new()
        .prefix(".vh-disk-")
        .tempdir_in(case)?;
    let directory = format!("Disk-{}", Utc::now().format("%Y%m%d-%H%M%S-%6f"));
    let request = Request {
        scan: None,
        recovery,
        stage: temp.path().to_path_buf(),
        source: source.into(),
        directory: directory.clone(),
    };
    let info = run(&request)?;
    if cancel.load(Ordering::Acquire) {
        return Err("Disk image import stopped.".into());
    }
    let summary = audit.join(format!("{directory}.json"));
    let files = audit.join(format!("{directory}.files.jsonl"));
    let destination = evidence.join(&directory);
    if destination.exists() || summary.exists() || files.exists() {
        return Err("Disk import already exists.".into());
    }
    fs::write(
        temp.path().join("summary.json"),
        serde_json::to_vec_pretty(&info)?,
    )?;
    fs::rename(temp.path().join("files.jsonl"), &files)?;
    if let Err(e) = fs::rename(temp.path().join("summary.json"), &summary) {
        let _ = fs::remove_file(&files);
        return Err(e.into());
    }
    if let Err(e) = fs::rename(temp.path().join("data"), destination) {
        let _ = fs::remove_file(&files);
        let _ = fs::remove_file(&summary);
        return Err(e.into());
    }
    Ok(info)
}

pub(crate) fn summaries(case: &Path) -> Vec<Summary> {
    let Ok(root) = case.canonicalize() else {
        return vec![];
    };
    let Ok(audit) = crate::evidence::audit_directory(&root) else {
        return vec![];
    };
    let Ok(entries) = fs::read_dir(audit) else {
        return vec![];
    };
    let mut images = vec![];
    for entry in entries.flatten() {
        let p = entry.path();
        let Some(name) = p.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if !name.starts_with("Disk-")
            || extension(&p) != "json"
            || !entry
                .metadata()
                .is_ok_and(|m| m.is_file() && m.len() <= 8 * 1024 * 1024)
        {
            continue;
        }
        if let Ok(f) = File::open(&p) {
            if let Ok(info) = serde_json::from_reader::<_, Summary>(io::BufReader::new(f)) {
                if info.directory == name {
                    images.push(info)
                }
            }
        }
    }
    images.sort_by(|a, b| a.directory.cmp(&b.directory));
    images
}

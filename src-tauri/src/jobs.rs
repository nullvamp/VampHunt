use chrono::Utc;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Mutex, OnceLock},
    thread,
    time::Duration,
};
use walkdir::WalkDir;

pub(crate) const APPROVED_VAMPARSER_SHA256: &str =
    "719ab27189feef99db9fd19c5251cacfa1a0471a97faab910967398eb2cb525f";

static ACTIVE_JOBS: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
static CANCELLATIONS: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

fn active_jobs() -> &'static Mutex<HashSet<String>> {
    ACTIVE_JOBS.get_or_init(|| Mutex::new(HashSet::new()))
}

fn cancellations() -> &'static Mutex<HashSet<String>> {
    CANCELLATIONS.get_or_init(|| Mutex::new(HashSet::new()))
}

#[derive(Serialize)]
pub struct ParserJobResult {
    pub(crate) job_id: String,
    pub(crate) parser: String,
    pub(crate) status: String,
    pub(crate) output: String,
    pub(crate) audit: String,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
    pub(crate) normalized: usize,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct ParserJobRecord {
    job_id: String,
    parser: String,
    status: String,
    phase: String,
    input: String,
    output: Option<String>,
    started_utc: String,
    updated_utc: String,
    completed_utc: Option<String>,
    normalized_events: usize,
    message: String,
}

#[derive(Serialize)]
pub(crate) struct SourceManifestEntry {
    pub(crate) path: String,
    pub(crate) size: u64,
    pub(crate) sha256: String,
}

fn allowed_parser(id: &str) -> bool {
    matches!(
        id,
        "evtx"
            | "linux-auth"
            | "linux-audit"
            | "linux-journal"
            | "linux-packages"
            | "linux-network"
            | "linux-files"
            | "linux-sessions"
            | "linux-access"
            | "linux-container"
            | "linux-container-log"
            | "linux-persistence"
            | "linux-processes"
            | "macos-unified"
            | "macos-fsevents"
            | "macos-system"
            | "macos-accounts"
            | "macos-logins"
            | "macos-access"
            | "macos-network"
            | "macos-files"
            | "macos-apps"
            | "macos-web"
            | "macos-startup"
            | "linux-system"
            | "linux-history"
            | "linux-cron"
            | "linux-unit"
            | "scheduled-tasks"
            | "powershell-history"
            | "browser-history"
            | "defender-history"
            | "ntfs-log"
            | "windows-search"
            | "timeline"
            | "pca"
            | "wer"
            | "wmi"
            | "registry"
            | "amcache"
            | "shimcache"
            | "shimcache-hive"
            | "prefetch"
            | "mft"
            | "usn"
            | "srum"
            | "recycle-bin"
            | "lnk"
            | "jump-lists"
    )
}

fn valid_job_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 80
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-')
}

#[cfg(test)]
fn generated_job_id() -> String {
    // Parallel workflow tests can start jobs in the same millisecond.
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    format!(
        "job-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

#[cfg(test)]
#[test]
fn test_job_ids_are_unique_within_the_process() {
    let ids = (0..512).map(|_| generated_job_id()).collect::<HashSet<_>>();
    assert_eq!(ids.len(), 512);
    assert!(ids.iter().all(|id| valid_job_id(id)));
}

fn canonical_descendant(child: &Path, parent: &Path, label: &str) -> Result<PathBuf, String> {
    let child = child
        .canonicalize()
        .map_err(|e| format!("Invalid {label} path: {e}"))?;
    let parent = parent
        .canonicalize()
        .map_err(|e| format!("Invalid parent path: {e}"))?;
    if !child.starts_with(&parent) {
        return Err(format!("The {label} path is outside its allowed folder."));
    }
    Ok(child)
}

fn case_subdir(case: &Path, name: &str) -> Result<PathBuf, String> {
    let expected = case.join(name);
    fs::create_dir_all(&expected).map_err(|e| format!("Could not create {name}: {e}"))?;
    canonical_descendant(&expected, case, name)
}

fn job_directory(case: &Path) -> Result<PathBuf, String> {
    let audit = case_subdir(case, "AUDIT")?;
    let jobs = audit.join("jobs");
    fs::create_dir_all(&jobs).map_err(|e| format!("Could not create job history: {e}"))?;
    canonical_descendant(&jobs, &audit, "job history")
}

fn job_path(directory: &Path, job_id: &str) -> Result<PathBuf, String> {
    if !valid_job_id(job_id) {
        return Err("The parser job identifier is invalid.".into());
    }
    Ok(directory.join(format!("{job_id}.json")))
}

fn save_job(directory: &Path, record: &ParserJobRecord) -> Result<(), String> {
    let path = job_path(directory, &record.job_id)?;
    fs::write(
        path,
        serde_json::to_vec_pretty(record).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("Could not save parser job state: {e}"))
}

fn set_job_state(
    directory: &Path,
    record: &mut ParserJobRecord,
    status: &str,
    phase: &str,
    message: impl Into<String>,
) -> Result<(), String> {
    record.status = status.to_owned();
    record.phase = phase.to_owned();
    record.message = message.into();
    record.updated_utc = Utc::now().to_rfc3339();
    if matches!(
        status,
        "completed" | "failed" | "normalization_failed" | "cancelled" | "interrupted"
    ) {
        record.completed_utc = Some(record.updated_utc.clone());
    }
    save_job(directory, record)
}

pub(crate) fn sha256(path: &Path) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 1024 * 1024];
    loop {
        let read = file.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        hash.update(&buffer[..read])
    }
    Some(format!("{:x}", hash.finalize()))
}

fn parser_source_file(parser: &str, path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|value| value.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let extension = path
        .extension()
        .map(|value| value.to_string_lossy().to_ascii_lowercase());
    match parser {
        "macos-files" => true,
        "evtx" => extension.as_deref() == Some("evtx"),
        "scheduled-tasks" => {
            crate::evidence::read_header(path).is_ok_and(|b| crate::evidence::task_header(&b))
        }
        "prefetch" => extension.as_deref() == Some("pf"),
        "lnk" => extension.as_deref() == Some("lnk"),
        "jump-lists" => {
            name.ends_with(".automaticdestinations-ms") || name.ends_with(".customdestinations-ms")
        }
        "recycle-bin" => name.starts_with("$i"),
        _ => false,
    }
}

fn cancellation_requested(job_id: &str) -> bool {
    cancellations()
        .lock()
        .is_ok_and(|jobs| jobs.contains(job_id))
}

fn join_output_reader(
    reader: Option<thread::JoinHandle<std::io::Result<Vec<u8>>>>,
    stream_name: &str,
) -> Result<Vec<u8>, String> {
    let Some(reader) = reader else {
        return Ok(Vec::new());
    };
    reader
        .join()
        .map_err(|_| format!("The Vamparser {stream_name} reader stopped unexpectedly"))?
        .map_err(|error| format!("Could not read Vamparser {stream_name}: {error}"))
}

fn recycle_content(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?.to_str()?;
    let suffix = name.strip_prefix("$I")?;
    let other = path.with_file_name(format!("$R{suffix}"));
    let meta = other.symlink_metadata().ok()?;
    (meta.is_file() && !meta.is_symlink()).then_some(other)
}

// Only use a matching volume directory. Different hosts often reuse drive letters.
fn ntfs_context(file: &Path, root: &Path) -> (String, Option<PathBuf>) {
    let Some(mut dir) = file.parent().filter(|p| p.starts_with(root)) else {
        return Default::default();
    };
    for part in ["$UsnJrnl", "$Extend"] {
        if dir != root
            && dir
                .file_name()
                .is_some_and(|n| n.eq_ignore_ascii_case(part))
        {
            dir = dir.parent().unwrap_or(root);
        }
    }
    let volume = dir
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| s.len() == 1 && s.as_bytes()[0].is_ascii_alphabetic())
        .map(|s| format!("{}:", s.to_ascii_uppercase()))
        .unwrap_or_default();
    let mut candidates = ["$MFT", "MFT"]
        .map(|n| dir.join(n))
        .into_iter()
        .filter(|p| p.exists());
    let companion = candidates.next().filter(|p| {
        candidates.next().is_none()
            && p.symlink_metadata()
                .is_ok_and(|m| m.is_file() && !m.is_symlink())
            && fs::File::open(p).is_ok_and(|mut f| {
                let mut head = [0; 4];
                f.read_exact(&mut head).is_ok() && head == *b"FILE"
            })
    });
    (volume, companion)
}

fn file_manifest(
    file: &Path,
    root: &Path,
    parser: &str,
) -> Result<Vec<SourceManifestEntry>, String> {
    let mut entries = Vec::new();
    let mut inputs = vec![file.to_owned()];
    if parser == "linux-audit" {
        inputs.extend(crate::evidence::audit_rotations(file)?);
    } else if parser == "usn" {
        inputs.extend(ntfs_context(file, root).1);
    } else if parser == "recycle-bin" {
        inputs.extend(recycle_content(file));
    } else {
        let name = file.file_name().ok_or("Missing input filename")?;
        inputs.extend(
            crate::evidence::companion_names(parser, name)
                .into_iter()
                .map(|n| file.with_file_name(n)),
        );
    }
    for path in inputs {
        let meta = match path.symlink_metadata() {
            Err(e)
                if path != file
                    && !matches!(parser, "usn" | "linux-audit")
                    && e.kind() == std::io::ErrorKind::NotFound =>
            {
                continue
            }
            other => other.map_err(|e| format!("Cannot inspect evidence. {e}"))?,
        };
        if !meta.is_file() || meta.is_symlink() {
            return Err("Parser input must be a regular file.".into());
        }
        let source = canonical_descendant(&path, root, "parser file")?;
        entries.push(SourceManifestEntry {
            path: source
                .strip_prefix(root)
                .map_err(|e| e.to_string())?
                .display()
                .to_string(),
            size: meta.len(),
            sha256: sha256(&source).ok_or("Could not hash a parser input.")?,
        });
    }
    Ok(entries)
}

fn directory_manifest(
    root: &Path,
    parser: &str,
    job_id: &str,
) -> Result<Vec<SourceManifestEntry>, String> {
    let mut paths = Vec::new();
    let depth = if matches!(
        parser,
        "macos-fsevents" | "macos-startup" | "macos-apps" | "macos-web" | "browser-history"
    ) {
        1
    } else if matches!(parser, "linux-processes" | "macos-unified") {
        3
    } else {
        usize::MAX
    };
    for candidate in WalkDir::new(root).max_depth(depth).follow_links(false) {
        if cancellation_requested(job_id) {
            return Err("Parser job cancelled.".into());
        }
        let candidate = candidate.map_err(|e| format!("Could not inventory parser input: {e}"))?;
        if !candidate.file_type().is_file() {
            continue;
        }
        let selected = if matches!(
            parser,
            "macos-unified"
                | "macos-fsevents"
                | "macos-startup"
                | "macos-apps"
                | "macos-web"
                | "browser-history"
        ) {
            crate::evidence::mac_activity_input(root, candidate.path(), parser)
        } else if parser == "linux-processes" {
            crate::evidence::process_input(root, candidate.path())
        } else {
            parser_source_file(parser, candidate.path())
        };
        if !selected {
            continue;
        }
        if parser == "recycle-bin" {
            paths.extend(recycle_content(candidate.path()));
        }
        paths.push(candidate.into_path());
    }
    // Leave CPU and disk bandwidth for interactive case reads during hashing.
    let threads = thread::available_parallelism()
        .map(|n| n.get().saturating_sub(1).clamp(1, 4))
        .unwrap_or(1);
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .map_err(|e| e.to_string())?;
    let mut entries = pool.install(|| {
        paths
            .par_iter()
            .map(|path| {
                if cancellation_requested(job_id) {
                    return Err("Parser job cancelled.".to_string());
                }
                let relative = path
                    .strip_prefix(root)
                    .map_err(|_| "A parser input escaped the evidence directory.".to_string())?;
                let size = path
                    .metadata()
                    .map_err(|error| format!("Could not read parser input metadata: {error}"))?
                    .len();
                let hash = sha256(path)
                    .ok_or_else(|| format!("Could not hash parser input: {}", path.display()))?;
                Ok(SourceManifestEntry {
                    path: relative.display().to_string(),
                    size,
                    sha256: hash,
                })
            })
            .collect::<Result<Vec<_>, String>>()
    })?;
    entries.sort_by(|left, right| left.path.cmp(&right.path));
    if entries.is_empty() {
        return Err(format!(
            "No {parser} artifacts were found in that directory."
        ));
    }
    Ok(entries)
}

struct PreparedJob {
    case: PathBuf,
    evidence: PathBuf,
    input: PathBuf,
    executable: PathBuf,
    executable_sha256: String,
    audit_dir: PathBuf,
    jobs_dir: PathBuf,
}

// Only the case's own disk importer writes the stream paths and digests used
// to resolve nonresident records. A loose $MFT has no trusted companion log.
fn mft_stream_manifest(job: &PreparedJob) -> Option<PathBuf> {
    let volume = job.input.parent()?;
    let collection = volume.parent()?;
    let name = collection.file_name()?.to_str()?;
    if !job.input.file_name()?.eq_ignore_ascii_case("$MFT")
        || !volume.file_name()?.to_str()?.starts_with("Volume-")
        || !name.starts_with("Disk-")
        || collection.parent()? != job.case.join("EVIDENCE")
        || !collection.starts_with(&job.evidence)
    {
        return None;
    }
    let log = job.audit_dir.join(format!("{name}.files.jsonl"));
    (log.is_file() && log.canonicalize().ok()? == log).then_some(log)
}

fn prepare_job(
    case_path: &str,
    evidence_path: &str,
    input_path: &str,
    parser_path: &str,
    parser: &str,
) -> Result<PreparedJob, String> {
    if !allowed_parser(parser) {
        return Err("That parser is not approved.".into());
    }
    let case = Path::new(case_path.trim())
        .canonicalize()
        .map_err(|_| "Open a valid case first.".to_string())?;
    if !case.join("case.json").is_file() {
        return Err("Open a valid VampHunt case first.".into());
    }
    let evidence = Path::new(evidence_path.trim())
        .canonicalize()
        .map_err(|_| "Open a valid evidence folder first.".to_string())?;
    let input = canonical_descendant(Path::new(input_path.trim()), &evidence, "artifact")?;
    let executable = Path::new(parser_path.trim())
        .canonicalize()
        .map_err(|_| "Vamparser is missing. Open Updates to restore it.".to_string())?;
    let executable_name = executable
        .file_name()
        .map(|value| value.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if !executable.is_file()
        || !(executable_name == "vamparser.exe"
            || (executable_name.starts_with("vamparser-") && executable_name.ends_with(".exe")))
    {
        return Err("Only vamparser.exe can be used by this runner.".into());
    }
    let executable_sha256 = sha256(&executable)
        .ok_or_else(|| "Could not verify the Vamparser executable.".to_string())?;
    if executable_sha256 != APPROVED_VAMPARSER_SHA256 {
        return Err("Vamparser failed integrity verification. Open Updates to repair it.".into());
    }
    let audit_dir = case_subdir(&case, "AUDIT")?;
    let jobs_dir = job_directory(&case)?;
    Ok(PreparedJob {
        case,
        evidence,
        input,
        executable,
        executable_sha256,
        audit_dir,
        jobs_dir,
    })
}

fn execute_job(
    prepared: PreparedJob,
    parser: String,
    mut job: ParserJobRecord,
) -> Result<ParserJobResult, String> {
    let started = Utc::now();
    let stamp = started.format("%Y%m%d-%H%M%S-%3f").to_string();
    set_job_state(
        &prepared.jobs_dir,
        &mut job,
        "running",
        "hashing",
        "Hashing source evidence",
    )?;
    let related_files = if prepared.input.is_file()
        && (matches!(
            parser.as_str(),
            "recycle-bin" | "wmi" | "usn" | "linux-audit" | "macos-files"
        ) || !crate::evidence::companion_suffixes(&parser).is_empty())
    {
        Some(file_manifest(&prepared.input, &prepared.evidence, &parser)?)
    } else {
        None
    };
    let volume = matches!(parser.as_str(), "mft" | "usn")
        .then(|| ntfs_context(&prepared.input, &prepared.evidence).0);
    let companion = related_files
        .as_ref()
        .filter(|_| parser == "usn")
        .and_then(|entries| entries.get(1))
        .map(|entry| prepared.evidence.join(&entry.path));
    let rotations: Vec<_> = related_files
        .iter()
        .filter(|_| parser == "linux-audit")
        .flat_map(|entries| entries.iter().skip(1))
        .map(|entry| prepared.evidence.join(&entry.path))
        .collect();
    let input_sha256 = if let Some(entries) = &related_files {
        entries.first().map(|e| e.sha256.clone())
    } else if prepared.input.is_file() {
        Some(sha256(&prepared.input).ok_or("Could not hash the selected input.")?)
    } else {
        None
    };
    let mut trash_inputs = Vec::new();
    let (input_manifest, input_manifest_sha256, input_files) =
        if prepared.input.is_dir() || related_files.is_some() {
            let entries = if let Some(entries) = related_files {
                entries
            } else {
                directory_manifest(&prepared.input, &parser, &job.job_id)?
            };
            let bytes = serde_json::to_vec_pretty(&entries).map_err(|e| e.to_string())?;
            let manifest = prepared
                .audit_dir
                .join(format!("source-{parser}-{stamp}.json"));
            fs::write(&manifest, &bytes)
                .map_err(|e| format!("Could not write the source manifest: {e}"))?;
            let mut digest = Sha256::new();
            digest.update(&bytes);
            let count = entries.len();
            if parser == "macos-files" && prepared.input.is_dir() {
                trash_inputs = entries;
            }
            (
                Some(crate::paths::display(&manifest)),
                Some(format!("{:x}", digest.finalize())),
                count,
            )
        } else {
            (None, None, 1)
        };
    if cancellation_requested(&job.job_id) {
        return Err("Parser job cancelled.".into());
    }

    let processed = case_subdir(&prepared.case, "PROCESSED")?;
    let output_dir = processed.join(&parser);
    fs::create_dir_all(&output_dir).map_err(|e| format!("Could not create parser output: {e}"))?;
    let output_dir = canonical_descendant(&output_dir, &processed, "parser output")?;
    let output = output_dir.join(format!("{stamp}.db"));
    job.output = Some(crate::paths::display(&output));
    set_job_state(
        &prepared.jobs_dir,
        &mut job,
        "running",
        "parsing",
        "Vamparser is processing the selected evidence",
    )?;

    let context = crate::linux_context::for_job(
        &prepared.case,
        &prepared.evidence,
        &prepared.input,
        &parser,
    )?;
    let mut command = Command::new(&prepared.executable);
    let apply_context = context.is_some()
        && matches!(
            parser.as_str(),
            "linux-packages"
                | "linux-network"
                | "linux-files"
                | "linux-auth"
                | "linux-processes"
                | "linux-sessions"
        );
    if apply_context {
        command.arg("--context-stdin").stdin(Stdio::piped());
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x00004000;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        command.creation_flags(BELOW_NORMAL_PRIORITY_CLASS | CREATE_NO_WINDOW);
    }
    command
        .arg("--json")
        .arg(&parser)
        .arg(&prepared.input)
        .arg("--output")
        .arg(&output);
    let clock_collection = if parser == "macos-unified"
        && (prepared.input.is_dir() || prepared.input.extension().is_some_and(|s| s == "tracev3"))
    {
        let folder = crate::mac_recovery::clock_root(&prepared.input, &prepared.evidence);
        command.arg("--collection").arg(&folder);
        Some(folder)
    } else {
        None
    };
    if let Some(label) = &volume {
        command.arg(format!("--volume={label}"));
    }
    let zone_manifest = (parser == "mft")
        .then(|| mft_stream_manifest(&prepared))
        .flatten();
    if let Some(log) = &zone_manifest {
        command.arg("--zone-manifest").arg(log);
    }
    if let Some(mft) = &companion {
        command.arg("--mft").arg(mft);
    }
    for path in &rotations {
        command.arg("--rotation").arg(path);
    }
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Could not start Vamparser: {e}"))?;

    if let Some((_, data)) = context.as_ref().filter(|_| apply_context) {
        let sent = child
            .stdin
            .take()
            .is_some_and(|mut input| input.write_all(data).is_ok());
        if !sent {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Could not deliver the saved Linux context to Vamparser.".into());
        }
    }
    let stdout_reader = child.stdout.take().map(|mut stream| {
        thread::spawn(move || {
            let mut bytes = Vec::new();
            let result = stream.read_to_end(&mut bytes);
            result.map(|_| bytes)
        })
    });
    let stderr_reader = child.stderr.take().map(|mut stream| {
        thread::spawn(move || {
            let mut bytes = Vec::new();
            let result = stream.read_to_end(&mut bytes);
            result.map(|_| bytes)
        })
    });

    let (exit_status, cancelled) = loop {
        if cancellation_requested(&job.job_id) {
            let _ = child.kill();
            let status = child
                .wait()
                .map_err(|e| format!("Could not stop Vamparser: {e}"))?;
            break (status, true);
        }
        if let Some(status) = child
            .try_wait()
            .map_err(|e| format!("Could not monitor Vamparser: {e}"))?
        {
            break (status, false);
        }
        thread::sleep(Duration::from_millis(100));
    };

    let stdout_bytes = join_output_reader(stdout_reader, "output")?;
    let stderr_bytes = join_output_reader(stderr_reader, "errors")?;
    let stdout = String::from_utf8_lossy(&stdout_bytes).trim().to_owned();
    let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_owned();

    let mut status = if cancelled {
        "cancelled"
    } else if exit_status.success() {
        "completed"
    } else {
        "failed"
    }
    .to_owned();
    let mut normalized = 0;
    let mut normalization_error = None;
    if exit_status.success() && !cancelled {
        set_job_state(
            &prepared.jobs_dir,
            &mut job,
            "running",
            "normalizing",
            "Adding parser records to the investigation database",
        )?;
        let database = crate::paths::case_database(&prepared.case)?;
        match crate::normalize::with_context(
            &parser,
            &output,
            &database,
            context.as_ref().map(|(s, _)| s),
            &trash_inputs,
        ) {
            Ok(count) => normalized = count,
            Err(error) => {
                status = "normalization_failed".into();
                normalization_error = Some(error);
            }
        }
    }

    if !cancelled {
        set_job_state(
            &prepared.jobs_dir,
            &mut job,
            "running",
            "verifying",
            "Verifying parser output and writing the audit record",
        )?;
    }
    let completed = Utc::now();
    let output_sha256 = if output.is_file() {
        sha256(&output)
    } else {
        None
    };
    let audit_path = prepared
        .audit_dir
        .join(format!("parser-{parser}-{stamp}.json"));
    let audit = serde_json::json!({
        "job_id": job.job_id, "parser": parser, "executable": prepared.executable,
        "parser_version": crate::parsers::VERSION,
        "linux_context":context.as_ref().map(|(summary,_)|summary),
        "volume":volume,"mft_companion":companion, "zone_manifest":zone_manifest,
        "mac_clock_collection":clock_collection,
        "mac_clock_inputs":if clock_collection.is_some() && exit_status.success() {crate::mac_recovery::clock_inputs(&output).map_err(|e|e.to_string())?} else {Vec::new()},
        "executable_sha256": prepared.executable_sha256, "evidence_root": prepared.evidence,
        "input": prepared.input, "input_sha256": input_sha256, "input_manifest": input_manifest,
        "input_manifest_sha256": input_manifest_sha256, "input_files": input_files,
        "output": output, "output_sha256": output_sha256, "started_utc": started.to_rfc3339(),
        "completed_utc": completed.to_rfc3339(), "duration_ms": (completed - started).num_milliseconds(),
        "status": status, "exit_code": exit_status.code(), "normalized_events": normalized,
        "normalization_error": normalization_error, "stdout": stdout, "stderr": stderr
    });
    fs::write(
        &audit_path,
        serde_json::to_vec_pretty(&audit).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("Could not write audit record: {e}"))?;

    job.normalized_events = normalized;
    let phase = status.clone();
    let message = match status.as_str() {
        "completed" if !rotations.is_empty() => {
            format!("Combined {input_files} audit logs into {normalized} events")
        }
        "completed" if normalized == 1 => "Parsed and normalized 1 event".to_string(),
        "completed" => format!("Parsed and normalized {normalized} events"),
        "cancelled" => "Cancelled by the analyst".to_string(),
        "normalization_failed" => "Parsing completed but normalization failed".to_string(),
        _ if stderr.is_empty() => "Vamparser exited with an error".to_string(),
        _ => stderr.clone(),
    };
    let message = if status == "completed"
        && matches!(
            parser.as_str(),
            "registry"
                | "amcache"
                | "shimcache-hive"
                | "wmi"
                | "ntfs-log"
                | "windows-search"
                | "timeline"
                | "pca"
                | "wer"
                | "usn"
                | "mft"
                | "linux-auth"
                | "linux-audit"
                | "linux-journal"
                | "linux-packages"
                | "linux-network"
                | "linux-files"
                | "linux-sessions"
                | "linux-access"
                | "linux-container"
                | "linux-container-log"
                | "linux-persistence"
                | "linux-processes"
                | "macos-unified"
                | "macos-fsevents"
                | "macos-system"
                | "macos-accounts"
                | "macos-logins"
                | "macos-access"
                | "macos-network"
                | "macos-files"
                | "macos-apps"
                | "macos-web"
                | "browser-history"
                | "macos-startup"
                | "linux-system"
                | "linux-history"
                | "linux-cron"
                | "linux-unit"
        )
        && !stderr.is_empty()
    {
        format!(
            "{message} · {}",
            stderr
                .lines()
                .next()
                .unwrap_or_default()
                .chars()
                .take(350)
                .collect::<String>()
        )
    } else {
        message
    };
    set_job_state(&prepared.jobs_dir, &mut job, &status, &phase, message)?;

    Ok(ParserJobResult {
        job_id: job.job_id,
        parser,
        status,
        output: crate::paths::display(&output),
        audit: crate::paths::display(&audit_path),
        stdout,
        stderr,
        normalized,
    })
}

fn run_parser_with_id(
    case_path: String,
    evidence_path: String,
    input_path: String,
    parser_path: String,
    parser: String,
    job_id: String,
) -> Result<ParserJobResult, String> {
    if !valid_job_id(&job_id) {
        return Err("The parser job identifier is invalid.".into());
    }
    let prepared = prepare_job(
        &case_path,
        &evidence_path,
        &input_path,
        &parser_path,
        &parser,
    )?;
    {
        let mut active = active_jobs()
            .lock()
            .map_err(|_| "The parser job registry is unavailable.".to_string())?;
        if !active.insert(job_id.clone()) {
            return Err("That parser job is already running.".into());
        }
    }
    let now = Utc::now().to_rfc3339();
    let mut job = ParserJobRecord {
        job_id: job_id.clone(),
        parser: parser.clone(),
        status: "running".into(),
        phase: "preparing".into(),
        input: crate::paths::display(&prepared.input),
        output: None,
        started_utc: now.clone(),
        updated_utc: now,
        completed_utc: None,
        normalized_events: 0,
        message: "Preparing parser job".into(),
    };
    if let Err(error) = save_job(&prepared.jobs_dir, &job) {
        active_jobs()
            .lock()
            .map_err(|_| "The parser job registry is unavailable.".to_string())?
            .remove(&job_id);
        return Err(error);
    }

    let result = execute_job(prepared, parser, job.clone());
    active_jobs()
        .lock()
        .map_err(|_| "The parser job registry is unavailable.".to_string())?
        .remove(&job_id);
    let was_cancelled = cancellations()
        .lock()
        .map_err(|_| "The parser cancellation registry is unavailable.".to_string())?
        .remove(&job_id);

    if let Err(error) = &result {
        let case = Path::new(case_path.trim())
            .canonicalize()
            .map_err(|_| "Open a valid case first.".to_string())?;
        let jobs = job_directory(&case)?;
        let cancelled = was_cancelled || error == "Parser job cancelled.";
        let status = if cancelled { "cancelled" } else { "failed" };
        let phase = status;
        let message = if cancelled {
            "Cancelled by the analyst".to_string()
        } else {
            error.clone()
        };
        let _ = set_job_state(&jobs, &mut job, status, phase, message);
    }
    result
}

#[cfg(test)]
pub(crate) fn run_parser_blocking(
    case_path: String,
    evidence_path: String,
    input_path: String,
    parser_path: String,
    parser: String,
) -> Result<ParserJobResult, String> {
    run_parser_with_id(
        case_path,
        evidence_path,
        input_path,
        parser_path,
        parser,
        generated_job_id(),
    )
}

#[tauri::command]
pub async fn run_parser(
    case_path: String,
    evidence_path: String,
    input_path: String,
    parser_path: Option<String>,
    parser: String,
    job_id: String,
) -> Result<ParserJobResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = crate::parsers::job_guard()?;
        let path = crate::parsers::managed_path()?;
        // Accept the former request field for compatibility. The analyst's
        // chosen file is imported once, never used as an execution path.
        let _ = parser_path;
        if path.is_symlink() {
            return Err("Vamparser must be installed locally through Updates.".into());
        }
        run_parser_with_id(
            case_path,
            evidence_path,
            input_path,
            crate::paths::display(&path),
            parser,
            job_id,
        )
    })
    .await
    .map_err(|e| format!("Parser worker stopped unexpectedly: {e}"))?
}

pub fn cancel_parser(case_path: String, job_id: String) -> Result<(), String> {
    if !valid_job_id(&job_id) {
        return Err("The parser job identifier is invalid.".into());
    }
    let is_active = active_jobs()
        .lock()
        .map_err(|_| "The parser job registry is unavailable.".to_string())?
        .contains(&job_id);
    if !is_active {
        return Err("That parser job is not running.".into());
    }
    cancellations()
        .lock()
        .map_err(|_| "The parser cancellation registry is unavailable.".to_string())?
        .insert(job_id.clone());
    let case = Path::new(case_path.trim())
        .canonicalize()
        .map_err(|_| "Open a valid case first.".to_string())?;
    let directory = job_directory(&case)?;
    let path = job_path(&directory, &job_id)?;
    if let Ok(bytes) = fs::read(&path) {
        if let Ok(mut record) = serde_json::from_slice::<ParserJobRecord>(&bytes) {
            set_job_state(
                &directory,
                &mut record,
                "cancelling",
                "cancelling",
                "Stopping Vamparser",
            )?;
        }
    }
    Ok(())
}

pub fn list_parser_jobs(case_path: String) -> Result<Vec<ParserJobRecord>, String> {
    let case = Path::new(case_path.trim())
        .canonicalize()
        .map_err(|_| "Open a valid case first.".to_string())?;
    if !case.join("case.json").is_file() {
        return Err("Open a valid VampHunt case first.".into());
    }
    let directory = job_directory(&case)?;
    let mut records = Vec::new();
    for entry in fs::read_dir(&directory).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        if !entry.file_type().map_err(|e| e.to_string())?.is_file()
            || entry.path().extension().and_then(|value| value.to_str()) != Some("json")
        {
            continue;
        }
        let Ok(bytes) = fs::read(entry.path()) else {
            continue;
        };
        let Ok(mut record) = serde_json::from_slice::<ParserJobRecord>(&bytes) else {
            continue;
        };
        record.input = crate::paths::readable(&record.input);
        record.output = record.output.as_deref().map(crate::paths::readable);
        if matches!(record.status.as_str(), "running" | "cancelling") {
            // A job can start or finish while this directory is being read.
            // Never replace a newer record with a stale "interrupted" state.
            let active = active_jobs()
                .lock()
                .map_err(|_| "The parser job registry is unavailable.".to_string())?
                .contains(&record.job_id);
            if active || fs::read(entry.path()).ok().as_ref() != Some(&bytes) {
                records.push(record);
                continue;
            }
            set_job_state(
                &directory,
                &mut record,
                "interrupted",
                "interrupted",
                "The application stopped before this job finished",
            )?;
        }
        records.push(record);
    }
    records.sort_by(|left, right| right.started_utc.cmp(&left.started_utc));
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_unknown_parser() {
        assert!(!allowed_parser("cmd.exe"));
        assert!(allowed_parser("evtx"));
    }

    #[test]
    fn approved_hash_has_sha256_length() {
        assert_eq!(APPROVED_VAMPARSER_SHA256.len(), 64);
        assert!(APPROVED_VAMPARSER_SHA256
            .chars()
            .all(|character| character.is_ascii_hexdigit()));
    }

    #[test]
    fn restricts_job_identifiers() {
        assert!(valid_job_id("91c31d66-5f20-4e16-a24e-2e67ce0c1219"));
        assert!(!valid_job_id("../outside"));
        assert!(!valid_job_id("job.json"));
    }

    #[test]
    fn retry_keeps_the_original_job_and_saves_the_success_separately() {
        let tmp = tempfile::tempdir().unwrap();
        let case = crate::cases::create_case(
            tmp.path().display().to_string(),
            "Retry".into(),
            "Test".into(),
        )
        .unwrap();
        let root = Path::new(&case.path);
        let evidence = root.join("EVIDENCE");
        let file = evidence.join("ConsoleHost_history.txt");
        fs::write(&file, b"Get-Date\r\nGet-Location\r\n").unwrap();
        let slot = "batch-b7c5b7a4-a65f-43b9-a892-5f5e10be580f-495-179";
        let retry = format!("{slot}-retry-1234abcd");
        let jobs = job_directory(root).unwrap();
        let prior = ParserJobRecord {
            job_id: slot.into(),
            parser: "powershell-history".into(),
            status: "failed".into(),
            phase: "failed".into(),
            input: file.display().to_string(),
            output: None,
            started_utc: "2026-01-01T00:00:00+00:00".into(),
            updated_utc: "2026-01-01T00:00:01+00:00".into(),
            completed_utc: Some("2026-01-01T00:00:01+00:00".into()),
            normalized_events: 0,
            message: "Temporary error".into(),
        };
        save_job(&jobs, &prior).unwrap();
        let original = job_path(&jobs, slot).unwrap();
        let before = fs::read(&original).unwrap();
        let parser = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("binaries/vamparser-x86_64-pc-windows-msvc.exe");
        let result = run_parser_with_id(
            case.path.clone(),
            evidence.display().to_string(),
            prior.input,
            parser.display().to_string(),
            prior.parser,
            retry.clone(),
        )
        .unwrap();
        assert_eq!(result.status, "completed");
        assert_eq!(result.normalized, 2);
        let history = list_parser_jobs(case.path).unwrap();
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].job_id, retry);
        assert_eq!(history[0].status, "completed");
        assert_eq!(history[1].job_id, slot);
        assert_eq!(history[1].status, "failed");
        assert_eq!(fs::read(original).unwrap(), before);
    }

    #[test]
    fn canonical_descendant_rejects_an_outside_path() {
        let root = std::env::temp_dir().join(format!("vamphunt-jobs-{}", std::process::id()));
        let evidence = root.join("evidence");
        let outside = root.join("outside");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&evidence).unwrap();
        fs::create_dir_all(&outside).unwrap();
        assert!(canonical_descendant(&outside, &evidence, "artifact").is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn usn_pairs_only_with_a_single_local_mft() {
        let root = std::env::temp_dir().join(format!("vh-ntfs-{}", std::process::id()));
        let journal = root.join(r"host\D\$Extend\$UsnJrnl\$J");
        let mft = root.join(r"host\D\$MFT");
        fs::create_dir_all(journal.parent().unwrap()).unwrap();
        fs::write(&journal, b"journal").unwrap();
        fs::write(root.join("$MFT"), b"FILE").unwrap();
        assert_eq!(ntfs_context(&journal, &root), ("D:".to_string(), None));
        fs::write(&mft, b"FILE").unwrap();
        assert_eq!(ntfs_context(&journal, &root).1.as_ref(), Some(&mft));
        assert_eq!(
            file_manifest(
                &journal.canonicalize().unwrap(),
                &root.canonicalize().unwrap(),
                "usn"
            )
            .unwrap()
            .len(),
            2
        );
        fs::write(mft.with_file_name("MFT"), b"FILE").unwrap();
        assert_eq!(ntfs_context(&journal, &root).1, None);
        assert_eq!(ntfs_context(&root.join("host").join("$J"), &root).0, "");
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn registry_manifest_hashes_both_companions() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        for name in ["SYSTEM", "SYSTEM.LOG1", "SYSTEM.LOG2", "OTHER.LOG1"] {
            fs::write(root.join(name), name).unwrap();
        }
        for parser in ["registry", "shimcache-hive", "amcache"] {
            let files = file_manifest(&root.join("SYSTEM"), &root, parser).unwrap();
            assert_eq!(files.len(), 3);
            assert_eq!(files[1].path, "SYSTEM.LOG1");
            assert_eq!(files[2].sha256, sha256(&root.join("SYSTEM.LOG2")).unwrap());
        }
    }

    #[test]
    fn recycle_manifest_includes_only_paired_content() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let input = root.join("$IABC");
        fs::write(&input, b"metadata").unwrap();
        fs::write(root.join("$RABC"), b"deleted").unwrap();
        fs::write(root.join("$RXYZ"), b"unrelated").unwrap();
        for files in [
            directory_manifest(&root, "recycle-bin", "bin-test").unwrap(),
            file_manifest(&input, &root, "recycle-bin").unwrap(),
        ] {
            assert_eq!(files.len(), 2);
            assert_eq!(files[1].path, "$RABC");
            assert_eq!(files[1].size, 7);
        }
    }

    #[test]
    fn directory_manifest_hashes_only_files_used_by_the_parser() {
        let root = std::env::temp_dir().join(format!("vamphunt-manifest-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).unwrap();
        fs::write(root.join("Security.evtx"), b"event log").unwrap();
        fs::write(root.join("notes.txt"), b"ignore").unwrap();
        let manifest = directory_manifest(&root, "evtx", "manifest-test").unwrap();
        assert_eq!(manifest.len(), 1);
        assert_eq!(manifest[0].path, "Security.evtx");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn stale_running_jobs_are_marked_interrupted() {
        let root = std::env::temp_dir().join(format!("vamphunt-stale-job-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).unwrap();
        fs::write(root.join("case.json"), b"{}").unwrap();
        fs::create_dir(root.join("AUDIT")).unwrap();
        let jobs = job_directory(&root).unwrap();
        let now = Utc::now().to_rfc3339();
        let record = ParserJobRecord {
            job_id: "stale-job".into(),
            parser: "evtx".into(),
            status: "running".into(),
            phase: "parsing".into(),
            input: "evidence".into(),
            output: None,
            started_utc: now.clone(),
            updated_utc: now,
            completed_utc: None,
            normalized_events: 0,
            message: String::new(),
        };
        save_job(&jobs, &record).unwrap();
        let records = list_parser_jobs(root.display().to_string()).unwrap();
        assert_eq!(records[0].status, "interrupted");
        fs::remove_dir_all(root).unwrap();
    }
}

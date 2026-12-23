use crate::platform::{EvidenceProfile, System};
use chrono::{DateTime, Utc};
use rayon::iter::{ParallelBridge, ParallelIterator};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    process::Command,
};
use tauri::Manager;
use walkdir::WalkDir;

mod artifact_detections;
mod folder_yara;
pub(crate) mod folders;
mod yara_scope;

pub(crate) fn prepare_feed(files: Vec<String>) -> Result<(String, usize, usize), String> {
    let mut pack = folder_yara::Pack::default();
    for text in files {
        pack.add(text.trim_start_matches('\u{feff}'))?;
    }
    let mut folder = folders::Folder::default();
    let source = pack.select(&mut folder, None);
    Ok((source, folder.report.yara_rules, folder.report.issue_count))
}

const CORRELATION_PACK: &str = include_str!("../../rules/vamphunt/correlations.json");

#[derive(Serialize)]
pub struct DetectionStatus {
    sigma_rules: usize,
    sigma_compatible: usize,
    hayabusa_rules: usize,
    chainsaw_rules: usize,
    correlation_rules: usize,
    yara_rules: usize,
    folders: Vec<folders::FolderReport>,
    rules_directory: String,
    sigma_release: String,
    yara_release: String,
    hayabusa_release: String,
    chainsaw_release: String,
    yara_x_version: String,
    hayabusa_version: String,
    chainsaw_version: String,
    file_ready: bool,
    event_ready: bool,
    artifact_ready: bool,
    ready: bool,
}

#[derive(Serialize)]
pub struct DetectionLead {
    id: i64,
    engine: String,
    rule_id: String,
    title: String,
    severity: String,
    target: String,
    source: String,
    created_utc: String,
    raw: String,
    supporting_events: i64,
}

#[derive(Serialize)]
pub struct DetectionRunSummary {
    yara_new_leads: usize,
    hayabusa_new_leads: usize,
    chainsaw_new_leads: usize,
    correlation_new_leads: usize,
    total_new_leads: usize,
    files_considered: usize,
    evtx_files: usize,
    profile: EvidenceProfile,
    yara: yara_scope::Selection,
    folders: Vec<folders::FolderReport>,
    skipped: Vec<&'static str>,
    layers_run: Vec<String>,
}

#[derive(Deserialize)]
struct CorrelationPack {
    version: String,
    rules: Vec<CorrelationRule>,
}

#[derive(Clone, Deserialize, Serialize)]
struct CorrelationRule {
    #[serde(skip)]
    folder: Option<String>,
    id: String,
    title: String,
    severity: String,
    kind: String,
    description: String,
    #[serde(default)]
    artifacts: Vec<String>,
    #[serde(default)]
    execution_artifacts: Vec<String>,
    #[serde(default)]
    deletion_artifacts: Vec<String>,
    #[serde(default)]
    file_names: Vec<String>,
    #[serde(default)]
    extensions: Vec<String>,
    #[serde(default)]
    decoy_extensions: Vec<String>,
    #[serde(default)]
    path_markers: Vec<String>,
    #[serde(default)]
    allowed_path_markers: Vec<String>,
    #[serde(default)]
    window_days: i64,
    #[serde(default)]
    minimum_artifact_types: usize,
    #[serde(default)]
    markers: Vec<String>,
    #[serde(default)]
    event_ids: Vec<i64>,
    #[serde(default)]
    group_markers: Vec<String>,
    #[serde(default)]
    minimum_count: usize,
    #[serde(default)]
    window_minutes: i64,
}

#[derive(Clone)]
struct EventEvidence {
    id: i64,
    timestamp: Option<String>,
    artifact: String,
    path: String,
    process: String,
    summary: String,
    source_database: String,
    source_table: String,
    source_row_id: String,
}

struct CasePaths {
    root: PathBuf,
    evidence: PathBuf,
    output: PathBuf,
    audit: PathBuf,
}

pub(crate) fn rules_root(app: Option<&tauri::AppHandle>) -> PathBuf {
    if let Ok(value) = std::env::var("VAMPHUNT_RULES") {
        return PathBuf::from(value);
    }
    if let Some(app) = app {
        if let Ok(resource) = app.path().resource_dir() {
            let bundled = resource.join("rules");
            if !cfg!(debug_assertions) || bundled.join("manifest.json").is_file() {
                return bundled;
            }
        }
    }
    #[cfg(any(debug_assertions, test))]
    {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("rules")
    }
    #[cfg(not(any(debug_assertions, test)))]
    {
        std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(|dir| dir.join("rules")))
            .unwrap_or_else(|| PathBuf::from("rules"))
    }
}

fn release(manifest: &Value, name: &str) -> String {
    manifest["sources"]
        .as_array()
        .and_then(|sources| sources.iter().find(|item| item["name"] == name))
        .and_then(|item| item["release"].as_str())
        .unwrap_or("Not installed")
        .to_owned()
}

fn locate_tree(root: &Path, required: &str) -> Option<PathBuf> {
    if root.join(required).is_dir() {
        return Some(root.to_owned());
    }
    WalkDir::new(root)
        .min_depth(1)
        .max_depth(2)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
        .find(|entry| entry.file_type().is_dir() && entry.path().join(required).is_dir())
        .map(|entry| entry.path().to_owned())
}

fn locate_file(root: &Path, name: &str) -> Option<PathBuf> {
    WalkDir::new(root)
        .max_depth(4)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
        .find(|entry| {
            entry.file_type().is_file()
                && entry
                    .file_name()
                    .to_string_lossy()
                    .eq_ignore_ascii_case(name)
        })
        .map(|entry| entry.path().to_owned())
}

fn hayabusa_engine(root: &Path) -> Option<PathBuf> {
    WalkDir::new(root.join("active/hayabusa-engine"))
        .max_depth(4)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_map(Result::ok)
        .find(|entry| {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            entry.file_type().is_file()
                && (name == "hayabusa.exe"
                    || (name.starts_with("hayabusa-") && name.ends_with("-win-x64.exe")))
        })
        .map(|entry| entry.path().to_owned())
}

pub(crate) fn engine_command(path: &Path) -> Command {
    let mut command = Command::new(path);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x00004000;
        command.creation_flags(CREATE_NO_WINDOW | BELOW_NORMAL_PRIORITY_CLASS);
    }
    command
}

fn executable_version(path: &Path) -> String {
    let is_hayabusa = path
        .file_name()
        .map(|name| {
            name.to_string_lossy()
                .to_ascii_lowercase()
                .starts_with("hayabusa")
        })
        .unwrap_or(false);
    engine_command(path)
        .arg(if is_hayabusa { "help" } else { "--version" })
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| {
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            if stdout.is_empty() {
                String::from_utf8_lossy(&output.stderr).trim().to_owned()
            } else {
                if is_hayabusa {
                    stdout.lines().next().unwrap_or_default().to_owned()
                } else {
                    stdout
                }
            }
        })
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "Not installed".into())
}

fn yaml_value(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let trimmed = line.trim();
        trimmed
            .strip_prefix(&format!("{key}:"))
            .map(|value| value.trim().trim_matches(['\'', '"']).to_ascii_lowercase())
    })
}

fn rule_level_is_enabled(text: &str) -> bool {
    let level = yaml_value(text, "level").unwrap_or_default();
    let status = yaml_value(text, "status").unwrap_or_else(|| "stable".into());
    matches!(level.as_str(), "medium" | "med" | "high" | "critical")
        && !matches!(status.as_str(), "deprecated" | "unsupported")
}

fn count_enabled_yaml(root: &Path) -> usize {
    WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|entry| {
            entry.file_type().is_file()
                && matches!(
                    entry.path().extension().and_then(|value| value.to_str()),
                    Some("yml" | "yaml")
                )
        })
        .filter(|entry| {
            fs::read_to_string(entry.path())
                .map(|text| rule_level_is_enabled(&text))
                .unwrap_or(false)
        })
        .count()
}

fn load_correlation_pack(root: &Path) -> Result<CorrelationPack, String> {
    let path = root.join("vamphunt").join("correlations.json");
    let text = fs::read_to_string(path).unwrap_or_else(|_| CORRELATION_PACK.to_owned());
    // EXE-only updates leave the old bundled file in place. Use the new
    // embedded pack only for an exact match to the previous stock rules.
    let digest = format!("{:x}", Sha256::digest(text.replace("\r\n","\n").trim().as_bytes()));
    let text = if matches!(digest.as_str(),
        "b260efc0947941025d155778355f80d7d8ac8feefa72ef29b390c8c044862cf2" |
        "2371312f33642d57cc6e8e4e7f257ab2aa156e736cad59915d0c178b0b019547" |
        "cde29b4f59489122fb8498902cc8e6646c39f4129d2c47cc659c9add7065be32" |
        "a8fbfee502a2b41bbf028dce8535e97230e0819f6670fcc49965937b688926ea" |
        "4278f003f7953288d52ef0f3d2c63013380dd9160f47529579bbd879890dc169" |
        "df1f8f0aed3818b213265463a868a93f13b451ec2ea1334ded78b22076241999" |
        "df328874aaa179f4e2bca8febf8c238c160a50d6a5a949cc7bbed1828faf64cc" |
        "3af14007694fb473d6340dd17653a7773e32b74f4f8d1f47e1c904016edb2923" |
        "17d96e17dbfda84585c62b5cc5a8c24b2414db638a40e6d88dae7b6f2e1f8056" |
        "777748f1a21f2ba2efe296c8a47ad2bf07917d78d7ba0571be6e9bbcfc46dbac" |
        "3b45df117c3933c6be25278341ee2dce4cf4a5021915c6cdd8d6630be3982538" |
        "5de527259aed9165fd4633eacfb5e2c302259fece43ffed0a94e2f1994653fac" |
        "827a1155e48c2d73a276a211b06f23fe200138dcf4b81f755e985e8476934a78" |
        "1f9cae070b8daca913e948bd1e4405b3341b7c50602f94af7e6f5a5b574d3b8b" |
        "efb06d59c46cd5a576b158c83a5130c6b70d469b5e5192e1adafdb9282b0eba4" |
        "accea82082322a6c5457b1deab581b08c3c3e58ffd9721ed076c572f22689b3c") {
        CORRELATION_PACK
    } else {
        &text
    };
    serde_json::from_str(text).map_err(|error| format!("Correlation rules are invalid: {error}"))
}

pub fn open_rule_directory(app: tauri::AppHandle) -> Result<(), String> {
    let root = rules_root(Some(&app));
    if !root.join("manifest.json").is_file() {
        return Err("The rules directory is unavailable.".into());
    }
    crate::reports::open_with_explorer(Path::new(&crate::paths::display(&root)), false)
}

pub fn detection_status(app: tauri::AppHandle) -> Result<DetectionStatus, String> {
    let _reading = crate::updates::read_guard()?;
    let root = rules_root(Some(&app));
    let manifest_bytes = fs::read(root.join("manifest.json"))
        .map_err(|_| "Rules are not installed. Run scripts\\sync-rules.ps1.".to_string())?;
    let manifest_text = String::from_utf8_lossy(&manifest_bytes);
    let manifest: Value = serde_json::from_str(manifest_text.trim_start_matches('\u{feff}'))
        .map_err(|error| format!("Rule manifest is invalid: {error}"))?;

    let yara_file = root.join("active/yara-core/packages/core/yara-rules-core.yar");
    let yara_rules = fs::read_to_string(&yara_file)
        .map(|text| {
            text.lines()
                .filter(|line| line.trim_start().starts_with("rule "))
                .count()
        })
        .unwrap_or(0);
    let yara_engine = root.join("active/yara-x/yr.exe");
    let hayabusa_engine = hayabusa_engine(&root);
    let hayabusa_tree = locate_tree(&root.join("active/hayabusa-rules"), "sigma");
    let (sigma_rules, hayabusa_rules) = hayabusa_tree
        .as_ref()
        .map(|tree| {
            (
                count_enabled_yaml(&tree.join("sigma")),
                count_enabled_yaml(&tree.join("hayabusa")),
            )
        })
        .unwrap_or_default();
    let chainsaw_engine = locate_file(&root.join("active/chainsaw-engine"), "chainsaw.exe");
    let chainsaw_tree = locate_tree(&root.join("active/chainsaw-rules"), "rules");
    let chainsaw_rules = chainsaw_tree
        .as_ref()
        .map(|tree| count_enabled_yaml(&tree.join("rules")))
        .unwrap_or(0);
    let correlation_rules = load_correlation_pack(&root)?.rules.len();
    let file_ready = yara_engine.is_file() && yara_file.is_file();
    let event_ready = hayabusa_engine.is_some() && hayabusa_tree.is_some();
    let artifact_ready = chainsaw_engine.is_some() && chainsaw_tree.is_some();
    Ok(DetectionStatus {
        sigma_rules,
        sigma_compatible: sigma_rules,
        hayabusa_rules,
        chainsaw_rules,
        correlation_rules,
        yara_rules,
        folders: folders::Folders::discover(&root).reports(),
        rules_directory: crate::paths::display(&root),
        sigma_release: release(&manifest, "sigma-core"),
        yara_release: release(&manifest, "yara-core"),
        hayabusa_release: release(&manifest, "hayabusa-rules"),
        chainsaw_release: release(&manifest, "chainsaw-rules"),
        yara_x_version: executable_version(&yara_engine),
        hayabusa_version: hayabusa_engine
            .as_deref()
            .map(executable_version)
            .unwrap_or_else(|| "Not installed".into()),
        chainsaw_version: chainsaw_engine
            .as_deref()
            .map(executable_version)
            .unwrap_or_else(|| "Not installed".into()),
        file_ready,
        event_ready,
        artifact_ready,
        ready: file_ready && event_ready && artifact_ready,
    })
}

fn case_paths(case_path: &str) -> Result<CasePaths, String> {
    let root = Path::new(case_path)
        .canonicalize()
        .map_err(|_| "Open a valid case first.".to_string())?;
    if !root.join("case.json").is_file() {
        return Err("Open a valid VampHunt case first.".into());
    }
    let evidence = root
        .join("EVIDENCE")
        .canonicalize()
        .map_err(|_| "The case evidence directory is unavailable.".to_string())?;
    for name in ["OUTPUT", "AUDIT", "DATABASE"] {
        fs::create_dir_all(root.join(name)).map_err(|error| error.to_string())?;
    }
    let output = root
        .join("OUTPUT")
        .canonicalize()
        .map_err(|e| e.to_string())?;
    let audit = root
        .join("AUDIT")
        .canonicalize()
        .map_err(|e| e.to_string())?;
    if !evidence.starts_with(&root) || !output.starts_with(&root) || !audit.starts_with(&root) {
        return Err("A case directory points outside this case.".into());
    }
    Ok(CasePaths {
        root,
        evidence,
        output,
        audit,
    })
}

fn validate_target(paths: &CasePaths, evidence_path: &str) -> Result<PathBuf, String> {
    let target = Path::new(evidence_path.trim())
        .canonicalize()
        .map_err(|_| {
            "The saved evidence is unavailable. Check the folder in Evidence.".to_string()
        })?;
    if !target.starts_with(&paths.evidence) {
        return Err("Import the source into this case before scanning it.".into());
    }
    if !target.is_file() && !target.is_dir() {
        return Err("The selected evidence target is unavailable.".into());
    }
    Ok(target)
}

pub(crate) fn ensure_detection_schema(db: &Connection) -> Result<(), String> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS detection_leads(
           id INTEGER PRIMARY KEY AUTOINCREMENT,
           engine TEXT NOT NULL, rule_id TEXT NOT NULL, title TEXT NOT NULL,
           severity TEXT NOT NULL, target TEXT NOT NULL, source TEXT NOT NULL,
           created_utc TEXT NOT NULL, raw TEXT NOT NULL,
           UNIQUE(engine,rule_id,target));
         CREATE TABLE IF NOT EXISTS detection_lead_events(
           lead_id INTEGER NOT NULL, event_id INTEGER NOT NULL,
           PRIMARY KEY(lead_id,event_id),
           FOREIGN KEY(lead_id) REFERENCES detection_leads(id),
           FOREIGN KEY(event_id) REFERENCES events(id));
         CREATE INDEX IF NOT EXISTS idx_detection_leads_rule ON detection_leads(rule_id);
         CREATE INDEX IF NOT EXISTS idx_detection_leads_review ON detection_leads(
           CASE severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 1 ELSE 0 END DESC,
           created_utc DESC,id DESC);
         CREATE INDEX IF NOT EXISTS idx_detection_leads_level ON detection_leads(severity);
         CREATE INDEX IF NOT EXISTS idx_detection_legacy_titles ON detection_leads(title)
           WHERE engine NOT IN ('VampHunt','YARA-X','Hayabusa/Sigma','Chainsaw');
         CREATE INDEX IF NOT EXISTS idx_detection_lead_events_event ON detection_lead_events(event_id);
         CREATE TABLE IF NOT EXISTS detection_state(
           name TEXT PRIMARY KEY, value TEXT NOT NULL, updated_utc TEXT NOT NULL);",
    )
    .map_err(|error| error.to_string())?;
    if events_table_exists(db).map_err(|e| e.to_string())? {
        db.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_source_record
             ON events(source_database,source_table,source_sql_rowid)",
            [],
        )
        .map_err(|error| error.to_string())?;
    }
    Ok(())
}

fn case_db(case_path: &str) -> Result<Connection, String> {
    let paths = case_paths(case_path)?;
    let db = Connection::open(crate::paths::case_database(&paths.root)?)
        .map_err(|error| error.to_string())?;
    ensure_detection_schema(&db)?;
    Ok(db)
}

#[allow(clippy::too_many_arguments)]
fn insert_lead(
    db: &Connection,
    engine: &str,
    rule_id: &str,
    title: &str,
    level: &str,
    target: &str,
    source: &str,
    raw: &str,
    event_ids: &[i64],
) -> Result<usize, String> {
    let inserted = db.prepare_cached(
        "INSERT OR IGNORE INTO detection_leads(engine,rule_id,title,severity,target,source,created_utc,raw)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
    ).map_err(|error| error.to_string())?.execute(
        params![engine, rule_id, title, level, target, source, Utc::now().to_rfc3339(), raw],
    ).map_err(|error| error.to_string())?;
    if inserted == 0 && folders::display_id(rule_id) != rule_id {
        folders::merge_sources(db, engine, rule_id, target, source)?;
    }
    if event_ids.is_empty() {
        return Ok(inserted);
    }
    let lead_id = db
        .query_row(
            "SELECT id FROM detection_leads WHERE engine=?1 AND rule_id=?2 AND target=?3",
            params![engine, rule_id, target],
            |row| row.get::<_, i64>(0),
        )
        .map_err(|error| error.to_string())?;
    // A later audit rotation can confirm or invalidate a previously unique match.
    // Keep the journal records and the lead ID when the analyst reruns the rules.
    if inserted==0 && engine=="VampHunt" && matches!(rule_id,"VH-MAC-003"|"VH-MAC-004") {
        db.execute("UPDATE detection_leads SET raw=?1 WHERE id=?2",params![raw,lead_id]).map_err(|e|e.to_string())?;
        db.execute("DELETE FROM detection_lead_events WHERE lead_id=?1 AND event_id IN
            (SELECT id FROM events WHERE id IN (SELECT event_id FROM detection_lead_events WHERE lead_id=?1)
            AND parser IN ('macos-logins','macos-unified'))",[lead_id]).map_err(|e|e.to_string())?;
    }
    if inserted==0 && engine=="VampHunt" && matches!(rule_id,"VH-MAC-005"|"VH-MAC-006"|"VH-MAC-007"|"VH-MAC-008"|"VH-MAC-009"|"VH-MAC-010"|"VH-MAC-011"|"VH-MAC-012"|"VH-MAC-013"|"VH-MAC-014"|"VH-MAC-015"|"VH-MAC-016"|"VH-MAC-017"|"VH-MAC-018"|"VH-MAC-019"|"VH-MAC-020"|"VH-MAC-021") {
        db.execute("UPDATE detection_leads SET raw=?1 WHERE id=?2",params![raw,lead_id]).map_err(|e|e.to_string())?;
        db.execute("DELETE FROM detection_lead_events WHERE lead_id=?1",[lead_id]).map_err(|e|e.to_string())?;
    }
    for event_id in event_ids {
        db.execute(
            "INSERT OR IGNORE INTO detection_lead_events(lead_id,event_id) VALUES(?1,?2)",
            params![lead_id, event_id],
        )
        .map_err(|error| error.to_string())?;
    }
    Ok(inserted)
}

fn metadata(rule: &Value, key: &str) -> Option<String> {
    rule["meta"].as_array()?.iter().find_map(|pair| {
        let values = pair.as_array()?;
        if values.first()?.as_str()? != key {
            return None;
        }
        values.get(1).map(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| value.to_string())
        })
    })
}

fn severity(value: &str) -> String {
    match value.trim().to_ascii_lowercase().as_str() {
        "crit" | "critical" => "Critical".into(),
        "high" => "High".into(),
        "med" | "medium" => "Medium".into(),
        "info" | "informational" | "low" => "Low".into(),
        _ => "Unknown".into(),
    }
}

fn severity_rank(value: &str) -> u8 {
    match severity(value).as_str() {
        "Critical" => 4,
        "High" => 3,
        "Medium" => 2,
        "Low" => 1,
        _ => 0,
    }
}

#[derive(Default)]
struct ScanInputs {
    has_evidence: bool,
    context_files: Vec<PathBuf>,
    files: usize,
    profile: EvidenceProfile,
    evtx_extensions: HashSet<String>,
    artifacts: Vec<PathBuf>,
    unsupported_evtx: usize,
}

// Probe the actual selection on the scan worker. A saved inventory might
// describe a different collection, or predate files added to the case.
fn scan_inputs(target: &Path) -> ScanInputs {
    let mut inputs = WalkDir::new(target)
        .follow_links(false)
        .into_iter()
        .par_bridge()
        .fold(ScanInputs::default, |mut inputs, entry| {
            let Ok(entry) = entry else {
                inputs.profile.unreadable += 1;
                return inputs;
            };
            if !entry.file_type().is_file() {
                return inputs;
            }
            inputs.files += 1;
            let path = entry.path();
            if context_kind(path).is_some() {
                inputs.context_files.push(path.to_owned());
            }
            let Ok(header) = crate::evidence::read_header(path) else {
                inputs.profile.unreadable += 1;
                return inputs;
            };
            inputs.has_evidence |= entry.file_name() != "evidence-import.json";
            let relative = path
                .strip_prefix(target)
                .ok()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new(entry.file_name()));
            if crate::disk_image::free_chunk(relative) { return inputs; }
            let p = &mut inputs.profile;
            let before = (p.evtx, p.evt, p.mft);
            p.observe_collected(path,relative, &header);
            if p.evtx != before.0 {
                // Hayabusa compares extensions case-sensitively.
                if let Some(ext) = path.extension().and_then(|e| e.to_str()).filter(|s| {
                    !s.is_empty()
                        && s.len() <= 32
                        && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                }) {
                    inputs.evtx_extensions.insert(ext.to_string());
                } else {
                    inputs.unsupported_evtx += 1;
                }
            }
            if before != (p.evtx, p.evt, p.mft) {
                inputs.artifacts.push(entry.into_path());
            }
            inputs
        })
        .reduce(ScanInputs::default, |mut a, b| {
            a.has_evidence |= b.has_evidence;
            a.files += b.files;
            a.profile.merge(b.profile);
            a.evtx_extensions.extend(b.evtx_extensions);
            a.artifacts.extend(b.artifacts);
            a.context_files.extend(b.context_files);
            a.unsupported_evtx += b.unsupported_evtx;
            a
        });
    inputs.profile.finish();
    inputs
}

fn checked_inputs(target: &Path) -> Result<ScanInputs, String> {
    let inputs = scan_inputs(target);
    if !inputs.has_evidence {
        return Err("No readable evidence files found. Refresh the folder in Evidence.".into());
    }
    Ok(inputs)
}

pub(crate) fn evidence_profile(
    case_path: String,
    evidence_path: String,
) -> Result<EvidenceProfile, String> {
    let target = validate_target(&case_paths(&case_path)?, &evidence_path)?;
    Ok(checked_inputs(&target)?.profile)
}

fn audit_path(paths: &CasePaths, prefix: &str) -> PathBuf {
    paths.audit.join(format!(
        "{}-{}.json",
        prefix,
        Utc::now().format("%Y%m%d-%H%M%S-%3f")
    ))
}

fn write_audit(paths: &CasePaths, prefix: &str, value: &Value) -> Result<(), String> {
    fs::write(
        audit_path(paths, prefix),
        serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?,
    )
    .map_err(|error| error.to_string())
}

pub(crate) fn path_context(command: &mut Command, dir: &str, name: &str) {
    command
        .arg("--define")
        .arg(format!("filepath={}", json!(dir)))
        .arg("--define")
        .arg(format!("filename={}", json!(name)));
}

// Two Signature Base documents rely on file context. Preserve their generic
// branches during the full scan, then evaluate the path branches on candidates.
pub(crate) fn context_kind(path: &Path) -> Option<&'static str> {
    let dir = path.parent()?;
    let name = path.file_name()?.to_str()?;
    if (name.starts_with("bash.log") || name.starts_with("sh.log")) && dir.ends_with("var/log") {
        return Some("/var/log");
    }
    if dir.components().rev().any(|c| c.as_os_str() == "App_Data")
        && dir
            .ancestors()
            .any(|p| p.ends_with("ScreenConnect/App_Data"))
    {
        return Some("\\ScreenConnect\\App_Data\\");
    }
    None
}

fn run_yara_scan_at_root(
    root: &Path,
    case_path: &str,
    evidence_path: &str,
    inputs: &ScanInputs,
    all_yara: bool,
    folders: &mut folders::Folders,
    include_disk:bool,
) -> Result<(usize, yara_scope::Selection,usize), String> {
    let profile = &inputs.profile;
    let paths = case_paths(case_path)?;
    let target = validate_target(&paths, evidence_path)?;
    let engine = root.join("active/yara-x/yr.exe");
    let rules = root.join("active/yara-core/packages/core/yara-rules-core.yar");
    if !engine.is_file() || !rules.is_file() {
        return Err("The YARA-X engine or YARA Core rules are missing.".into());
    }
    let scoped = yara_scope::ScopedRules::prepare(&engine, &rules, profile, all_yara)?;
    let mut selection = scoped.selection.clone();
    let mut args = Vec::new();
    for (index, folder) in folders.entries.iter().enumerate() {
        for id in &folder.report.excluded {
            selection
                .excluded_rules
                .push(format!("{} / {id}", folder.report.name));
        }
        if let Some(path) = &folder.yara {
            args.push(format!("pack{index}:{}", path.display()));
        }
    }
    selection.excluded = selection.excluded_rules.len();
    if selection.excluded > 0 {
        selection.reason = "Excluded explicit OS mismatches";
    }
    // YARA-X compiles each source in its own namespace but walks the evidence
    // only once. A broken custom source must never prevent the built-in scan.
    let contextual = folders
        .entries
        .iter()
        .any(|f| f.path_context && f.yara.is_some());
    let scan = |extra: &[String], target:&Path, compiled:Option<&Path>| {
        let mut command = engine_command(&engine);
        command.args([
            "scan",
            "--output-format",
            "ndjson",
            "--print-meta",
            "--print-tags",
            "--print-namespace",
            "--ignore-invalid-rules",
            "--disable-warnings",
            "--no-mmap",
            "--cpu-limit",
            "50",
            "--threads",
            "4",
            "--timeout",
            "3600",
            "--skip-larger",
            "2147483648",
        ]);
        if contextual && !extra.is_empty() {
            path_context(&mut command, "", "");
        }
        if target.is_dir() {
            command.arg("--recursive");
        }
        if let Some(bundle)=compiled {
            // YARA-X interprets the colon in a verbatim Windows path as a
            // namespace separator. Pass just the bundle name from its own directory.
            command
                .current_dir(bundle.parent().ok_or("Missing compiled rule directory")?)
                .arg("--compiled-rules")
                .arg(bundle.file_name().ok_or("Missing compiled rule filename")?);
        } else {
            command.arg(scoped.path()).args(extra);
        }
        command
            .arg(target)
            .output()
            .map_err(|e| format!("Could not start YARA-X: {e}"))
            .and_then(|output| {
                if output.status.success() {
                    Ok(output)
                } else {
                    Err(format!(
                        "YARA-X failed: {}",
                        String::from_utf8_lossy(&output.stderr).trim()
                    ))
                }
            })
    };
    let mut custom = true;
    let mut output = match scan(&args,&target,None) {
        Ok(output) => {
            let diagnostics = String::from_utf8_lossy(&output.stderr);
            for folder in &mut folders.entries {
                if let Some(path) = &folder.yara {
                    folder.report.layers.push("YARA-X");
                    let filename = path.file_name().unwrap().to_string_lossy();
                    for error in diagnostics
                        .split("error[")
                        .skip(1)
                        .filter(|s| s.contains(filename.as_ref()))
                    {
                        folder.report.warn(format!(
                            "YARA-X {}",
                            error.lines().next().unwrap_or_default()
                        ));
                    }
                }
            }
            output
        }
        Err(e) if !args.is_empty() => {
            for folder in &mut folders.entries {
                if folder.yara.is_some() {
                    folder.report.warn(format!("Folder scan failed. {e}"));
                }
            }
            custom=false;
            scan(&[],&target,None)?
        }
        Err(e) => return Err(e),
    };
    let mut additional=0usize;
    if include_disk {
        let image=crate::disk_image::summaries(&paths.root).into_iter().find(|s|s.artifacts_only && paths.evidence.join(&s.directory)==target)
            .ok_or("Choose the saved compact disk import before scanning the original.")?;
        // Compile once for the whole source set, including folder namespaces.
        let workspace = tempfile::tempdir_in(&paths.output).map_err(|e|e.to_string())?;
        let bundle = workspace.path().join("disk.yarc");
        let mut compiler = engine_command(&engine);
        compiler.args(["compile","--ignore-invalid-rules","--disable-warnings","--output"]).arg(&bundle);
        if contextual && custom {path_context(&mut compiler,"","");}
        compiler.arg(scoped.path());
        if custom {compiler.args(&args);}
        let status=compiler.output().map_err(|e| e.to_string())?;
        if !status.status.success() {return Err(format!("Could not prepare disk scan rules. {}",String::from_utf8_lossy(&status.stderr)));}
        let summary=crate::disk_image::scan_remaining(&paths.root,&image,|batch|{
            let result=scan(&[],batch,Some(&bundle))?;
            for line in String::from_utf8_lossy(&result.stdout).lines().filter(|s|!s.trim().is_empty()){
                let mut value:Value=serde_json::from_str(line)?;
                let hit=Path::new(value["path"].as_str().ok_or("Missing YARA match path")?).canonicalize()?;
                let rel=hit.strip_prefix(batch.canonicalize()?)?.to_owned();
                let mut hash=Sha256::new();
                std::io::copy(&mut fs::File::open(&hit)?,&mut hash)?;
                value["path"]=json!(format!("{} :: {}",image.directory,rel.display()));
                value["image_source"]=json!({"image":image.source,"image_sha256":image.sha256,"path":rel,"file_sha256":format!("{:x}",hash.finalize())});
                output.stdout.push(b'\n');
                output.stdout.extend(serde_json::to_vec(&value)?);
            }
            Ok(())
        }).map_err(|e|e.to_string())?;
        if summary.files!=image.deferred_files {return Err(format!("Only {} of {} disk files were available for YARA. Check the original or run a full import.",summary.files,image.deferred_files));}
        additional=summary.files as usize;
    }
    for (index, folder) in folders
        .entries
        .iter_mut()
        .enumerate()
        .filter(|(_, f)| f.path_context)
    {
        let Some(pack) = &folder.yara else { continue };
        for file in &inputs.context_files {
            let Some(kind) = context_kind(file) else {
                continue;
            };
            let Ok(relative) = file.strip_prefix(&paths.evidence) else {
                continue;
            };
            if context_kind(relative) != Some(kind) {
                continue;
            }
            let dir = if kind == "/var/log" {
                kind.to_owned()
            } else {
                format!(
                    "\\{}\\",
                    relative
                        .parent()
                        .unwrap()
                        .to_string_lossy()
                        .replace('/', "\\")
                )
            };
            let mut cmd = engine_command(&engine);
            cmd.args([
                "scan",
                "--output-format",
                "ndjson",
                "--print-meta",
                "--print-tags",
                "--print-namespace",
                "--disable-warnings",
                "--no-mmap",
                "--skip-larger",
                "2147483648",
                "--timeout",
                "60",
            ]);
            path_context(&mut cmd, &dir, &file.file_name().unwrap().to_string_lossy());
            match cmd
                .arg(format!("pack{index}:{}", pack.display()))
                .arg(file)
                .output()
            {
                Ok(extra) if extra.status.success() => {
                    for line in String::from_utf8_lossy(&extra.stdout).lines() {
                        let mut record: Value =
                            serde_json::from_str(line).map_err(|e| e.to_string())?;
                        if let Some(rules) = record["rules"].as_array_mut() {
                            // The ordinary content scan already handled all other rules.
                            rules.retain(|r| {
                                r["identifier"].as_str().is_some_and(|id| {
                                    id.starts_with("EXPL_Citrix_Netscaler_ADC_ForensicArtifacts_")
                                        || id.starts_with("SUSP_ScreenConnect_")
                                })
                            });
                            if !rules.is_empty() {
                                output.stdout.push(b'\n');
                                output.stdout.extend(record.to_string().as_bytes());
                            }
                        }
                    }
                }
                _ => folder.report.warn(format!(
                    "Could not check file context for {}",
                    relative.display()
                )),
            }
        }
    }
    let connection = case_db(case_path)?;
    let db = connection
        .unchecked_transaction()
        .map_err(|e| e.to_string())?;
    let mut inserted = 0;
    let mut core_definitions = None;
    for line in String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
    {
        let value: Value =
            serde_json::from_str(line).map_err(|e| format!("Invalid YARA-X result: {e}"))?;
        let path = value["path"].as_str().unwrap_or_default();
        let Some(hits) = value["rules"].as_array() else {
            continue;
        };
        let core_ids = hits
            .iter()
            .filter(|rule| rule["namespace"] == "default")
            .filter_map(|rule| rule["identifier"].as_str())
            .collect::<HashSet<_>>();
        // Process the built-in match first regardless of the output order.
        for rule in hits
            .iter()
            .filter(|r| r["namespace"] == "default")
            .chain(hits.iter().filter(|r| r["namespace"] != "default"))
        {
            let Some(id) = rule["identifier"].as_str() else {
                continue;
            };
            let namespace = rule["namespace"].as_str().unwrap_or("default");
            let (stored_id, source) = if namespace == "default" {
                (id.to_owned(), "YARA Forge Core")
            } else {
                let folder = namespace
                    .strip_prefix("pack")
                    .and_then(|i| i.parse::<usize>().ok())
                    .and_then(|index| folders.entries.get_mut(index))
                    .ok_or_else(|| format!("Unexpected YARA-X namespace {namespace}"))?;
                let fingerprint = folder
                    .definitions
                    .get(id)
                    .ok_or_else(|| format!("Unknown YARA rule {id} from {}", folder.report.name))?;
                folder.report.matches += 1;
                if core_ids.contains(id)
                    && core_definitions
                        .get_or_insert_with(|| folder_yara::core_fingerprints(scoped.path()))
                        .get(id)
                        == Some(fingerprint)
                {
                    folders::merge_sources(&db, "YARA-X", id, path, &folder.report.name)?;
                    continue;
                }
                (
                    folders::storage_id(id, fingerprint),
                    folder.report.name.as_str(),
                )
            };
            let title = metadata(rule, "description")
                .or_else(|| metadata(rule, "threat_name"))
                .unwrap_or_else(|| id.to_owned());
            let level = metadata(rule, "severity")
                .or_else(|| metadata(rule, "level"))
                .map(|value| severity(&value))
                .unwrap_or_else(|| "Unknown".into());
            let mut raw = rule.clone();
            raw["namespace"] = json!(source);
            if let Some(image)=value.get("image_source"){raw["image_source"]=image.clone();}
            if stored_id != id {
                raw["definition"] = json!(stored_id.rsplit_once('=').map(|(_, key)| key));
            }
            inserted += insert_lead(
                &db,
                "YARA-X",
                &stored_id,
                &title,
                &level,
                path,
                source,
                &raw.to_string(),
                &[],
            )?;
        }
    }
    db.commit().map_err(|e| e.to_string())?;
    write_audit(
        &paths,
        "yara-x",
        &json!({
            "engine":"YARA-X", "rule_source":"YARA Forge Core", "target":target,"additional_disk_files":additional,
            "profile":profile, "yara":selection, "folders":folders.entries.iter().filter(|f|f.yara.is_some() || !f.report.excluded.is_empty()).map(|f|&f.report).collect::<Vec<_>>(),
            "completed_utc":Utc::now().to_rfc3339(), "new_leads":inserted
        }),
    )?;
    Ok((inserted, selection,additional))
}

#[tauri::command]
pub async fn run_yara_scan(
    app: tauri::AppHandle,
    case_path: String,
    evidence_path: String,
) -> Result<usize, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let _reading = crate::updates::read_guard()?;
        let root = rules_root(Some(&app));
        let target = validate_target(&case_paths(&case_path)?, &evidence_path)?;
        let inputs = scan_inputs(&target);
        let mut folders = folders::Folders::discover(&root);
        folders.prepare(&inputs.profile, false);
        run_yara_scan_at_root(
            &root,
            &case_path,
            &evidence_path,
            &inputs,
            false,
            &mut folders,
            false,
        )
        .map(|v| v.0)
    })
    .await
    .map_err(|error| error.to_string())?
}

fn scalar(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(value) => value.clone(),
        Value::Bool(value) => value.to_string(),
        Value::Number(value) => value.to_string(),
        other => other.to_string(),
    }
}

// Normalized EVTX keys end in ":<record number>". Narrow the candidate set
// before applying the existing host, summary and full suffix checks.
fn index_evtx_records(db: &Connection) -> rusqlite::Result<()> {
    if events_table_exists(db)? {
        db.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_detection_evtx_number ON events(
                substr(source_row_id,length(rtrim(source_row_id,'0123456789'))+1)
             ) WHERE artifact_type='evtx';",
        )?;
    }
    Ok(())
}

fn hayabusa_event_id(db: &Connection, value: &Value) -> Option<i64> {
    let computer = scalar(&value["Computer"]);
    let event_id = scalar(&value["EventID"]);
    let record_id = scalar(&value["RecordID"]);
    if event_id.is_empty() || record_id.is_empty() {
        return None;
    }
    let query = if record_id.bytes().all(|b| b.is_ascii_digit()) {
        "SELECT id FROM events WHERE artifact_type='evtx'
           AND substr(source_row_id,length(rtrim(source_row_id,'0123456789'))+1)=?3
           AND (?1='' OR lower(coalesce(host,''))=lower(?1))
           AND summary LIKE ?2 AND source_row_id LIKE '%:'||?3 ORDER BY id LIMIT 1"
    } else {
        "SELECT id FROM events WHERE artifact_type='evtx'
           AND (?1='' OR lower(coalesce(host,''))=lower(?1))
           AND summary LIKE ?2 AND source_row_id LIKE '%:'||?3 ORDER BY id LIMIT 1"
    };
    db.prepare_cached(query)
        .ok()?
        .query_row(
            params![computer, format!("% event {event_id}"), record_id],
            |record| record.get(0),
        )
        .optional()
        .ok()
        .flatten()
}

fn run_hayabusa_scan_at_root(
    root: &Path,
    case_path: &str,
    evidence_path: &str,
    extensions: &HashSet<String>,
    folder: Option<&folders::Folder>,
) -> Result<usize, String> {
    let paths = case_paths(case_path)?;
    let target = validate_target(&paths, evidence_path)?;
    let engine =
        hayabusa_engine(root).ok_or_else(|| "The Hayabusa event engine is missing.".to_string())?;
    let rule_tree = locate_tree(&root.join("active/hayabusa-rules"), "sigma")
        .ok_or_else(|| "Hayabusa event rules are missing.".to_string())?;
    let output_dir = paths.output.join("Hayabusa");
    fs::create_dir_all(&output_dir).map_err(|error| error.to_string())?;
    let output_file = output_dir.join(format!(
        "detections-{}.jsonl",
        Utc::now().format("%Y%m%d-%H%M%S-%3f")
    ));
    let mut command = engine_command(&engine);
    command
        .arg("dfir-timeline")
        .arg(if target.is_dir() {
            "--directory"
        } else {
            "--file"
        })
        .arg(&target);
    if extensions.iter().any(|ext| ext != "evtx") {
        command
            .arg("--target-file-ext")
            .args(extensions.iter().filter(|ext| *ext != "evtx"));
    }
    let output = command
        .arg("--rules")
        .arg(folder.and_then(|f| f.sigma.as_ref()).unwrap_or(&rule_tree))
        .arg("--rules-config")
        .arg(rule_tree.join("config"))
        .arg("--output")
        .arg(&output_file)
        .arg("--output-type")
        .arg("jsonl")
        .arg("--no-wizard")
        .arg("--quiet")
        .arg("--quiet-errors")
        .arg("--no-summary")
        .arg("--no-color")
        .arg("--iso-8601")
        .arg("--min-level")
        .arg("medium")
        .arg("--exclude-status")
        .arg("deprecated")
        .arg("--clobber")
        .output()
        .map_err(|error| format!("Could not start Hayabusa: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "Hayabusa failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let connection = case_db(case_path)?;
    // A successful engine run with no detections may leave no JSONL file.
    let file = match fs::File::open(&output_file) {
        Ok(file) => {
            if file.metadata().map_err(|e| e.to_string())?.len() > 0 {
                index_evtx_records(&connection).map_err(|e| e.to_string())?;
            }
            Some(file)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("Could not read Hayabusa output: {e}")),
    };
    let db = connection
        .unchecked_transaction()
        .map_err(|e| e.to_string())?;
    let mut inserted = 0;
    for line in file.into_iter().flat_map(|f| BufReader::new(f).lines()) {
        let line = line.map_err(|e| format!("Could not read Hayabusa output: {e}"))?;
        let value: Value = match serde_json::from_str(&line) {
            Ok(value) => value,
            Err(_) => continue,
        };
        let rule_id = scalar(&value["RuleID"]);
        let title = scalar(&value["RuleTitle"]);
        if rule_id.is_empty() || title.is_empty() {
            continue;
        }
        let target_text = format!(
            "{} | {} event {} | record {} | {}",
            scalar(&value["Computer"]),
            scalar(&value["Channel"]),
            scalar(&value["EventID"]),
            scalar(&value["RecordID"]),
            scalar(&value["Timestamp"])
        );
        let event_ids = hayabusa_event_id(&db, &value)
            .into_iter()
            .collect::<Vec<_>>();
        let rule_id = folders::yaml_id(folder, &rule_id)?;
        inserted += insert_lead(
            &db,
            "Hayabusa/Sigma",
            &rule_id,
            &title,
            &severity(&scalar(&value["Level"])),
            &target_text,
            folder.map_or("Yamato Security Hayabusa rules and SigmaHQ", |f| {
                f.report.name.as_str()
            }),
            &line,
            &event_ids,
        )?;
    }
    db.commit().map_err(|e| e.to_string())?;
    write_audit(
        &paths,
        "hayabusa",
        &json!({
            "engine":"Hayabusa", "rule_source":folder.map_or("Hayabusa rules with SigmaHQ", |f|f.report.name.as_str()), "target":target,
            "result_file":output_file, "completed_utc":Utc::now().to_rfc3339(), "new_leads":inserted
        }),
    )?;
    Ok(inserted)
}

fn value_at<'a>(value: &'a Value, pointer: &str) -> Option<&'a Value> {
    value.pointer(pointer).filter(|value| !value.is_null())
}

fn chainsaw_inner_path(value: &Value) -> String {
    [
        "/document/data/FullPath",
        "/document/data/Event/EventData/Image",
        "/document/data/Event/EventData/TargetFilename",
        "/document/data/Event/EventData/ServiceFileName",
    ]
    .iter()
    .find_map(|pointer| value_at(value, pointer).map(scalar))
    .unwrap_or_default()
}

fn chainsaw_quality_excluded(title: &str, value: &Value) -> bool {
    let title = title.to_ascii_lowercase();
    if title != "conhost.exe suspicious location" && title != "svchost.exe suspicious location" {
        return false;
    }
    let path = chainsaw_inner_path(value)
        .replace('\\', "/")
        .to_ascii_lowercase();
    path.contains("windows/winsxs/")
        || path.contains("windows/system32/")
        || path.contains("windows/syswow64/")
        || path.contains("windows/prefetch/")
}

fn purge_known_chainsaw_false_positives(db: &Connection) -> Result<(), String> {
    // Before the first parser run, SQLite cannot resolve the links' events
    // foreign key. There are no parsed events to unlink at that point.
    if events_table_exists(db).map_err(|e| e.to_string())? {
        db.execute(
        "DELETE FROM detection_lead_events WHERE lead_id IN (
           SELECT id FROM detection_leads WHERE engine='Chainsaw'
             AND lower(title) IN ('conhost.exe suspicious location','svchost.exe suspicious location')
             AND (lower(raw) LIKE '%windows/prefetch/%' OR lower(raw) LIKE '%windows/winsxs/%'
                  OR lower(raw) LIKE '%windows/system32/%' OR lower(raw) LIKE '%windows/syswow64/%'))",
        [],
    ).map_err(|error| error.to_string())?;
    }
    db.execute(
        "DELETE FROM detection_leads WHERE engine='Chainsaw'
           AND lower(title) IN ('conhost.exe suspicious location','svchost.exe suspicious location')
           AND (lower(raw) LIKE '%windows/prefetch/%' OR lower(raw) LIKE '%windows/winsxs/%'
                OR lower(raw) LIKE '%windows/system32/%' OR lower(raw) LIKE '%windows/syswow64/%')",
        [],
    )
    .map_err(|error| error.to_string())?;
    Ok(())
}

fn stable_rule_id(prefix: &str, group: &str, title: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(group.as_bytes());
    hasher.update([0]);
    hasher.update(title.as_bytes());
    let digest = format!("{:x}", hasher.finalize());
    format!("{prefix}-{}", &digest[..16])
}

fn run_chainsaw_scan_at_root(
    root: &Path,
    case_path: &str,
    evidence_path: &str,
    inputs: &ScanInputs,
    folder: Option<&folders::Folder>,
) -> Result<usize, String> {
    let Some(group) = inputs.profile.chainsaw_rules() else {
        return Ok(0);
    };
    let paths = case_paths(case_path)?;
    let target = validate_target(&paths, evidence_path)?;
    let engine = locate_file(&root.join("active/chainsaw-engine"), "chainsaw.exe")
        .ok_or_else(|| "The Chainsaw artifact engine is missing.".to_string())?;
    let rule_tree = locate_tree(&root.join("active/chainsaw-rules"), "rules")
        .ok_or_else(|| "Chainsaw artifact rules are missing.".to_string())?;
    let rules_path = folder
        .and_then(|f| f.chainsaw.clone())
        .unwrap_or_else(|| rule_tree.join("rules").join(group));
    // Only verified inputs. Keep each command below the Windows command-line limit.
    let mut records = Vec::new();
    let mut remaining = inputs.artifacts.as_slice();
    while !remaining.is_empty() {
        let mut budget = 26000usize;
        let count = remaining
            .iter()
            .take_while(|path| {
                let length = path.as_os_str().len() + 3;
                if length > budget {
                    return false;
                }
                budget -= length;
                true
            })
            .count()
            .max(1);
        let (batch, rest) = remaining.split_at(count);
        remaining = rest;
        let output = engine_command(&engine)
            .arg("hunt")
            .arg("--rule")
            .arg(&rules_path)
            .args(batch)
            .args(["--jsonl", "-q", "--skip-errors", "--load-unknown"])
            .output()
            .map_err(|error| format!("Could not start Chainsaw: {error}"))?;
        if !output.status.success() {
            return Err(format!(
                "Chainsaw failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        records.extend_from_slice(&output.stdout);
        if !records.is_empty() && !records.ends_with(b"\n") {
            records.push(b'\n');
        }
    }
    let output_dir = paths.output.join("Chainsaw");
    fs::create_dir_all(&output_dir).map_err(|error| error.to_string())?;
    let output_file = output_dir.join(format!(
        "detections-{}.jsonl",
        Utc::now().format("%Y%m%d-%H%M%S-%3f")
    ));
    fs::write(&output_file, &records).map_err(|error| error.to_string())?;
    let connection = case_db(case_path)?;
    let db = connection
        .unchecked_transaction()
        .map_err(|e| e.to_string())?;
    if folder.is_none() {
        purge_known_chainsaw_false_positives(&db)?;
    }
    let mut inserted = 0;
    for line in String::from_utf8_lossy(&records).lines() {
        let value: Value = match serde_json::from_str(line) {
            Ok(value) => value,
            Err(_) => continue,
        };
        let level = scalar(&value["level"]);
        let status = scalar(&value["status"]);
        if severity_rank(&level) < 2
            || matches!(
                status.to_ascii_lowercase().as_str(),
                "deprecated" | "unsupported"
            )
        {
            continue;
        }
        let title = scalar(&value["name"]);
        let group = scalar(&value["group"]);
        if title.is_empty() || chainsaw_quality_excluded(&title, &value) {
            continue;
        }
        let source_path = scalar(&value["document"]["path"]);
        let inner_path = chainsaw_inner_path(&value);
        let target_text = if inner_path.is_empty() {
            source_path
        } else {
            format!("{inner_path} | source: {source_path}")
        };
        inserted += insert_lead(
            &db,
            "Chainsaw",
            &folders::yaml_id(folder, &stable_rule_id("CHAINSAW", &group, &title))?,
            &title,
            &severity(&level),
            &target_text,
            folder.map_or("WithSecureLabs Chainsaw rules", |f| f.report.name.as_str()),
            line,
            &[],
        )?;
    }
    db.commit().map_err(|e| e.to_string())?;
    write_audit(
        &paths,
        "chainsaw",
        &json!({
            "engine":"Chainsaw", "rule_source":folder.map_or("WithSecureLabs Chainsaw rules",|f|f.report.name.as_str()), "target":target,
            "rule_group": if group.is_empty() { "evtx + mft" } else { group },
            "result_file":output_file,
            "quality_gate":"medium or higher; deprecated, unsupported, and known system-path false positives excluded",
            "completed_utc":Utc::now().to_rfc3339(), "new_leads":inserted
        }),
    )?;
    Ok(inserted)
}

fn normalized_path(value: &str) -> String {
    value.replace('/', "\\").to_ascii_lowercase()
}

fn basename(value: &str) -> String {
    value
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(value)
        .trim()
        .to_ascii_lowercase()
}

fn extension(value: &str) -> String {
    basename(value)
        .rsplit_once('.')
        .map(|(_, ext)| ext.to_ascii_lowercase())
        .unwrap_or_default()
}

fn event_path(event: &EventEvidence) -> String {
    if event.path.trim().is_empty() {
        event.process.clone()
    } else {
        event.path.clone()
    }
}

fn event_json(rule: &CorrelationRule, events: &[EventEvidence]) -> String {
    json!({
        "description": rule.description,
        "events": events.iter().map(|event| json!({
            "event_id":event.id, "timestamp":event.timestamp, "artifact":event.artifact,
            "path":event.path, "process":event.process, "summary":event.summary,
            "source_database":event.source_database, "source_table":event.source_table,
            "source_row_id":event.source_row_id
        })).collect::<Vec<_>>()
    })
    .to_string()
}

fn parse_time(value: Option<&str>) -> Option<DateTime<Utc>> {
    let value = value?;
    DateTime::parse_from_rfc3339(value)
        .map(|value| value.with_timezone(&Utc))
        .ok()
        .or_else(|| {
            chrono::NaiveDateTime::parse_from_str(value, "%Y-%m-%d %H:%M:%S%.f UTC")
                .ok()
                .map(|value| value.and_utc())
        })
}

fn within_days(before: Option<&str>, after: Option<&str>, days: i64) -> bool {
    let (Some(before), Some(after)) = (parse_time(before), parse_time(after)) else {
        return false;
    };
    let difference = after.signed_duration_since(before);
    difference.num_seconds() >= 0 && difference.num_days() <= days
}

fn rule_by_kind<'a>(pack: &'a CorrelationPack, kind: &str) -> Option<&'a CorrelationRule> {
    pack.rules.iter().find(|rule| rule.kind == kind)
}

fn refresh_vamphunt_rules(db: &Connection, pack: &CorrelationPack) -> Result<(), String> {
    for rule in &pack.rules {
        db.execute(
            "DELETE FROM detection_lead_events WHERE lead_id IN (
               SELECT id FROM detection_leads
               WHERE title=?1 AND source LIKE '% cross-artifact rules'
                 AND engine NOT IN ('VampHunt','YARA-X','Hayabusa/Sigma','Chainsaw'))",
            params![rule.title],
        )
        .map_err(|error| error.to_string())?;
        db.execute(
            "DELETE FROM detection_leads
             WHERE title=?1 AND source LIKE '% cross-artifact rules'
               AND engine NOT IN ('VampHunt','YARA-X','Hayabusa/Sigma','Chainsaw')",
            params![rule.title],
        )
        .map_err(|error| error.to_string())?;
    }
    db.execute(
        "DELETE FROM detection_state
         WHERE name LIKE '%_rule_pack' AND name<>'vamphunt_rule_pack'",
        [],
    )
    .map_err(|error| error.to_string())?;
    let installed = db
        .query_row(
            "SELECT value FROM detection_state WHERE name='vamphunt_rule_pack'",
            [],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(|error| error.to_string())?;
    if installed.as_deref() == Some(pack.version.as_str()) {
        return Ok(());
    }
    let tx = db
        .unchecked_transaction()
        .map_err(|error| error.to_string())?;
    // The version records the last scan. Earlier matches and their source
    // links belong to the investigation, even after the rule pack changes.
    tx.execute(
        "INSERT INTO detection_state(name,value,updated_utc)
         VALUES('vamphunt_rule_pack',?1,?2)
         ON CONFLICT(name) DO UPDATE SET value=excluded.value,updated_utc=excluded.updated_utc",
        params![pack.version, Utc::now().to_rfc3339()],
    )
    .map_err(|error| error.to_string())?;
    tx.commit().map_err(|error| error.to_string())
}

pub(crate) fn run_correlation_scan_at_root(root: &Path, case_path: &str) -> Result<usize, String> {
    let pack = load_correlation_pack(root)?;
    scan_correlations(case_path, &pack, None)
}

fn scan_correlations(
    case_path: &str,
    pack: &CorrelationPack,
    folder: Option<&str>,
) -> Result<usize, String> {
    let paths = case_paths(case_path)?;
    let db = case_db(case_path)?;
    if !events_table_exists(&db).map_err(|e| e.to_string())? {
        return Ok(0);
    }
    if folder.is_none() {
        refresh_vamphunt_rules(&db, pack)?;
    }

    if pack.rules.iter().all(|r|r.kind.starts_with("macos_")) {
        let inserted=artifact_detections::macos(&db,pack)?;
        write_audit(&paths,"vamphunt-correlations",&json!({
            "engine":"VampHunt","rule_source":folder.unwrap_or("VampHunt cross-artifact rules"),
            "completed_utc":Utc::now().to_rfc3339(),"rules":pack.rules.len(),"new_leads":inserted
        }))?;
        return Ok(inserted);
    }
    let single_rules = pack
        .rules
        .iter()
        .filter(|rule| {
            matches!(
                rule.kind.as_str(),
                "user_writable_executable"
                    | "named_file"
                    | "system_binary_location"
                    | "double_extension"
            )
        })
        .cloned()
        .collect::<Vec<_>>();
    let mut pending = Vec::<(CorrelationRule, EventEvidence, String)>::new();
    let mut pending_counts = HashMap::<String, usize>::new();
    let mut seen = HashSet::<(String, String)>::new();
    let mut executions = HashMap::<String, Vec<EventEvidence>>::new();
    let mut deletions = HashMap::<String, Vec<EventEvidence>>::new();
    let mut writable = HashMap::<String, Vec<EventEvidence>>::new();
    let mut statement = db
        .prepare(
            "SELECT id,timestamp_utc,artifact_type,coalesce(path,''),coalesce(process,''),summary,
                source_database,source_table,source_row_id FROM events
         WHERE artifact_type NOT IN ('macos_fsevents','macos_unified','macos_records','macos_startup','macos_web','macos_apps','macos_access','macos_network','macos_files','browser_context','linux_auth','linux_system','linux_history','linux_cron','linux_unit','linux_audit','linux_journal','linux_journal_containers','linux_packages','linux_files','linux_network','linux_access','linux_sessions','linux_processes','linux_sockets','linux_cgroups','linux_containers','linux_mounts','linux_container_logs','linux_persistence') AND (coalesce(path,'')<>'' OR coalesce(process,'')<>'')",
        )
        .map_err(|error| error.to_string())?;
    let rows = statement
        .query_map([], |row| {
            Ok(EventEvidence {
                id: row.get(0)?,
                timestamp: row.get(1)?,
                artifact: row.get(2)?,
                path: row.get(3)?,
                process: row.get(4)?,
                summary: row.get(5)?,
                source_database: row.get(6)?,
                source_table: row.get(7)?,
                source_row_id: row.get(8)?,
            })
        })
        .map_err(|error| error.to_string())?;
    for row in rows {
        let event = row.map_err(|error| error.to_string())?;
        let candidate = event_path(&event);
        let path = normalized_path(&candidate);
        let name = basename(&candidate);
        let ext = extension(&candidate);
        for rule in &single_rules {
            if !rule.artifacts.iter().any(|item| item == &event.artifact) {
                continue;
            }
            let matched = match rule.kind.as_str() {
                "user_writable_executable" => {
                    rule.extensions.iter().any(|item| item == &ext)
                        && rule.path_markers.iter().any(|item| path.contains(item))
                }
                "named_file" => rule.file_names.iter().any(|item| item == &name),
                "system_binary_location" => {
                    rule.file_names.iter().any(|item| item == &name)
                        && path.contains('\\')
                        && !rule
                            .allowed_path_markers
                            .iter()
                            .any(|item| path.contains(item))
                }
                "double_extension" => {
                    let parts = name.split('.').collect::<Vec<_>>();
                    parts.len() >= 3
                        && rule.extensions.iter().any(|item| item == &ext)
                        && rule
                            .decoy_extensions
                            .iter()
                            .any(|item| item == parts[parts.len() - 2])
                }
                _ => false,
            };
            if !matched {
                continue;
            }
            let key = (rule.id.clone(), format!("{}:{candidate}", event.artifact));
            let count = pending_counts.entry(rule.id.clone()).or_default();
            if *count < 2_000 && seen.insert(key) {
                *count += 1;
                pending.push((rule.clone(), event.clone(), candidate.clone()));
            }
        }
        if name.is_empty() {
            continue;
        }
        if pack.rules.iter().any(|rule| {
            rule.kind == "execution_then_deletion"
                && rule
                    .execution_artifacts
                    .iter()
                    .any(|item| item == &event.artifact)
        }) {
            executions
                .entry(name.clone())
                .or_default()
                .push(event.clone());
        }
        if pack.rules.iter().any(|rule| {
            rule.kind == "execution_then_deletion"
                && rule
                    .deletion_artifacts
                    .iter()
                    .any(|item| item == &event.artifact)
        }) {
            deletions
                .entry(name.clone())
                .or_default()
                .push(event.clone());
        }
        if matches!(
            event.artifact.as_str(),
            "prefetch" | "shimcache" | "lnk" | "jump_list" | "amcache"
        ) && [
            "\\downloads\\",
            "\\appdata\\local\\temp\\",
            "\\appdata\\roaming\\",
            "\\windows\\temp\\",
            "\\programdata\\",
            "\\users\\public\\",
        ]
        .iter()
        .any(|marker| path.contains(marker))
        {
            writable.entry(name).or_default().push(event);
        }
    }
    drop(statement);

    let mut inserted = 0;
    for (rule, event, candidate) in pending {
        inserted += insert_lead(
            &db,
            "VampHunt",
            &rule.id,
            &rule.title,
            &rule.severity,
            &format!("{} | {}", candidate, event.summary),
            rule.folder
                .as_deref()
                .unwrap_or("VampHunt cross-artifact rules"),
            &event_json(&rule, std::slice::from_ref(&event)),
            &[event.id],
        )?;
    }

    if let Some(rule) = rule_by_kind(pack, "execution_then_deletion") {
        for (name, deleted_events) in deletions {
            if !rule.extensions.iter().any(|item| item == &extension(&name)) {
                continue;
            }
            let Some(executed_events) = executions.get(&name) else {
                continue;
            };
            for deleted in deleted_events {
                let Some(executed) = executed_events.iter().find(|executed| {
                    within_days(
                        executed.timestamp.as_deref(),
                        deleted.timestamp.as_deref(),
                        rule.window_days,
                    )
                }) else {
                    continue;
                };
                let pair = vec![executed.clone(), deleted.clone()];
                let target = format!(
                    "{} | execution: {} | deletion: {}",
                    name,
                    executed.timestamp.as_deref().unwrap_or("unknown"),
                    deleted.timestamp.as_deref().unwrap_or("unknown")
                );
                inserted += insert_lead(
                    &db,
                    "VampHunt",
                    &rule.id,
                    &rule.title,
                    &rule.severity,
                    &target,
                    rule.folder
                        .as_deref()
                        .unwrap_or("VampHunt cross-artifact rules"),
                    &event_json(rule, &pair),
                    &[executed.id, deleted.id],
                )?;
            }
        }
    }

    if let Some(rule) = rule_by_kind(pack, "corroborated_user_writable") {
        for (name, mut related) in writable {
            if !rule.extensions.iter().any(|item| item == &extension(&name)) {
                continue;
            }
            if let Some(executed) = executions.get(&name) {
                related.extend(executed.iter().cloned());
            }
            related.sort_by_key(|event| event.id);
            related.dedup_by_key(|event| event.id);
            let mut artifacts = related
                .iter()
                .map(|event| event.artifact.clone())
                .collect::<HashSet<_>>()
                .into_iter()
                .collect::<Vec<_>>();
            artifacts.sort();
            if artifacts.len() < rule.minimum_artifact_types.max(2) {
                continue;
            }
            let event_ids = related.iter().map(|event| event.id).collect::<Vec<_>>();
            inserted += insert_lead(
                &db,
                "VampHunt",
                &rule.id,
                &rule.title,
                &rule.severity,
                &format!("{name} | artifacts: {}", artifacts.join(", ")),
                rule.folder
                    .as_deref()
                    .unwrap_or("VampHunt cross-artifact rules"),
                &event_json(rule, &related),
                &event_ids,
            )?;
        }
    }
    if folder.is_none()
        || pack.rules.iter().any(|rule| {
            !matches!(
                rule.kind.as_str(),
                "user_writable_executable"
                    | "named_file"
                    | "system_binary_location"
                    | "double_extension"
                    | "corroborated_user_writable"
                    | "execution_then_deletion"
            )
        })
    {
        inserted += artifact_detections::scan(&paths.root, &db, pack)?;
    }
    write_audit(
        &paths,
        "vamphunt-correlations",
        &json!({
            "engine":"VampHunt", "rule_source":folder.unwrap_or("VampHunt cross-artifact rules"),
            "completed_utc":Utc::now().to_rfc3339(), "rules":pack.rules.len(), "new_leads":inserted
        }),
    )?;
    Ok(inserted)
}

fn events_table_exists(db: &Connection) -> rusqlite::Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='events')",
        [],
        |row| row.get(0),
    )
}

fn has_parsed_events(case_path: &str) -> Result<bool, String> {
    let db = crate::investigation::database(case_path)?;
    if !events_table_exists(&db).map_err(|e| e.to_string())? {
        return Ok(false);
    }
    db.query_row("SELECT EXISTS(SELECT 1 FROM events)", [], |row| row.get(0))
        .map_err(|e| e.to_string())
}

fn scan_at_root(
    root: &Path,
    case_path: &str,
    evidence_path: &str,
    all_yara: bool,
    include_disk:bool,
    stage: impl Fn(&'static str),
) -> Result<DetectionRunSummary, String> {
    stage("Identifying operating systems and artifacts");
    let paths = case_paths(case_path)?;
    let target = validate_target(&paths, evidence_path)?;
    let inputs = checked_inputs(&target)?;
    let mut layers_run = Vec::new();
    let mut skipped = Vec::new();
    stage("Checking local rule folders");
    let mut folders = folders::Folders::discover(root);
    folders.prepare(&inputs.profile, all_yara);
    stage("Scanning files with YARA-X");
    if include_disk {stage("Verifying the original disk and scanning additional files with YARA-X");}
    let (yara_new_leads, yara,additional) = run_yara_scan_at_root(
        root,
        case_path,
        evidence_path,
        &inputs,
        all_yara,
        &mut folders,
        include_disk,
    )?;
    if include_disk {layers_run.push(format!("YARA-X checked {additional} additional files on disk"));}
    layers_run.push("YARA-X file scan".into());
    if inputs.unsupported_evtx > 0 {
        skipped.push("Hayabusa skipped logs with unsupported extensions");
    }
    let hayabusa_new_leads = if !inputs.evtx_extensions.is_empty() {
        stage("Checking event logs with Hayabusa and Sigma");
        layers_run.push("Hayabusa and Sigma event scan".into());
        let mut total = run_hayabusa_scan_at_root(
            root,
            case_path,
            evidence_path,
            &inputs.evtx_extensions,
            None,
        )?;
        for folder in folders.entries.iter_mut().filter(|f| f.sigma.is_some()) {
            let result = run_hayabusa_scan_at_root(
                root,
                case_path,
                evidence_path,
                &inputs.evtx_extensions,
                Some(folder),
            );
            total += folder.report.record("Hayabusa/Sigma", result);
        }
        total
    } else {
        skipped.push("No compatible EVTX files for Hayabusa");
        0
    };
    let chainsaw_new_leads = if !inputs.artifacts.is_empty() {
        stage("Scanning artifacts with Chainsaw");
        layers_run.push("Chainsaw artifact scan".into());
        let mut total = run_chainsaw_scan_at_root(root, case_path, evidence_path, &inputs, None)?;
        for folder in folders.entries.iter_mut().filter(|f| f.chainsaw.is_some()) {
            let result =
                run_chainsaw_scan_at_root(root, case_path, evidence_path, &inputs, Some(folder));
            total += folder.report.record("Chainsaw", result);
        }
        total
    } else {
        skipped.push("No event logs or MFT files for Chainsaw");
        0
    };
    let prefix=match inputs.profile.system{
        _ if inputs.profile.unreadable!=0||inputs.profile.mft!=0=>None,
        System::Linux=>Some("linux_"),
        System::MacOS=>Some("macos_"),
        _=>None,
    };
    let correlation_new_leads = if !has_parsed_events(case_path)? {
        skipped.push("No parsed events for case correlation");
        0
    } else {
        stage("Correlating parsed events with VampHunt");
        layers_run.push("VampHunt case-wide correlation".into());
        let mut total = if let Some(prefix)=prefix {
            let mut pack=load_correlation_pack(root)?;
            pack.rules.retain(|r|r.kind.starts_with(prefix));
            scan_correlations(case_path,&pack,None)?
        }else{run_correlation_scan_at_root(root,case_path)?};
        for folder in folders
            .entries
            .iter_mut()
            .filter(|f| !f.correlations.is_empty())
        {
            if let Some(prefix)=prefix{
                folder.correlations.retain(|r|r.kind.starts_with(prefix));
                if folder.correlations.is_empty(){continue}
            }
            let pack = CorrelationPack {
                version: "local".into(),
                rules: std::mem::take(&mut folder.correlations),
            };
            let result = scan_correlations(case_path, &pack, Some(&folder.report.name));
            total += folder.report.record("VampHunt", result);
        }
        total
    };
    let total_new_leads =
        yara_new_leads + hayabusa_new_leads + chainsaw_new_leads + correlation_new_leads;
    let summary = DetectionRunSummary {
        yara_new_leads,
        hayabusa_new_leads,
        chainsaw_new_leads,
        correlation_new_leads,
        total_new_leads,
        files_considered: inputs.files+additional,
        evtx_files: inputs.profile.evtx as usize,
        profile: inputs.profile,
        yara,
        folders: folders.reports(),
        skipped,
        layers_run,
    };
    stage("Saving scan summary");
    let mut audit = serde_json::to_value(&summary).map_err(|e| e.to_string())?;
    audit["target"] = json!(target);
    write_audit(&paths, "detection-run", &audit)?;
    Ok(summary)
}

#[tauri::command]
pub async fn run_detection_scan(
    app: tauri::AppHandle,
    webview: tauri::Webview,
    on_progress: Option<tauri::ipc::JavaScriptChannelId>,
    case_path: String,
    evidence_path: String,
    all_yara: Option<bool>,
    include_disk:Option<bool>,
) -> Result<DetectionRunSummary, String> {
    let progress = on_progress.map(|id| id.channel_on::<_, &'static str>(webview));
    tauri::async_runtime::spawn_blocking(move || {
        let _reading = crate::updates::read_guard()?;
        let root = rules_root(Some(&app));
        scan_at_root(
            &root,
            &case_path,
            &evidence_path,
            all_yara.unwrap_or(false),
            include_disk.unwrap_or(false),
            |name| {
                if let Some(channel) = &progress {
                    let _ = channel.send(name);
                }
            },
        )
    })
    .await
    .map_err(|error| error.to_string())?
}

pub fn list_detection_leads(case_path: String) -> Result<Vec<DetectionLead>, String> {
    let Some(db) = crate::leads::open(&case_path)? else {
        return Ok(Vec::new());
    };
    let mut statement = db.prepare(
        "SELECT lead.id,lead.engine,lead.rule_id,lead.title,lead.severity,lead.target,
                lead.source,lead.created_utc,lead.raw,
                (SELECT count(*) FROM detection_lead_events link WHERE link.lead_id=lead.id)
         FROM detection_leads lead
         ORDER BY CASE lead.severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 1 ELSE 0 END DESC,
                  lead.created_utc DESC,lead.id DESC"
    ).map_err(|error| error.to_string())?;
    let rows = statement
        .query_map([], |row| {
            Ok(DetectionLead {
                id: row.get(0)?,
                engine: row.get(1)?,
                rule_id: folders::display_id(&row.get::<_, String>(2)?).to_owned(),
                title: row.get(3)?,
                severity: row.get(4)?,
                target: row.get(5)?,
                source: row.get(6)?,
                created_utc: row.get(7)?,
                raw: row.get(8)?,
                supporting_events: row.get(9)?,
            })
        })
        .map_err(|error| error.to_string())?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_pack_upgrade_keeps_existing_links() {
        let db = Connection::open_in_memory().unwrap();
        ensure_detection_schema(&db).unwrap();
        db.execute_batch("CREATE TABLE events(id INTEGER PRIMARY KEY);
            INSERT INTO events VALUES(1);
            INSERT INTO detection_state(name,value,updated_utc) VALUES('vamphunt_rule_pack','2026-09-03.6','earlier');").unwrap();
        let pack: CorrelationPack = serde_json::from_str(CORRELATION_PACK).unwrap();
        insert_lead(&db,"VampHunt","VH-XART-001","Existing","High","host","VampHunt artifact correlation rules","{}",&[1]).unwrap();
        refresh_vamphunt_rules(&db,&pack).unwrap();
        assert_eq!(db.query_row("SELECT count(*) FROM detection_leads l JOIN detection_lead_events d ON l.id=d.lead_id",[],|r|r.get::<_,i64>(0)).unwrap(),1);
    }

    #[test]
    fn legacy_refresh_preserves_current_matches_and_their_links() {
        let db = Connection::open_in_memory().unwrap();
        ensure_detection_schema(&db).unwrap();
        db.execute_batch(
            "CREATE TABLE events(id INTEGER PRIMARY KEY);
             INSERT INTO events VALUES(1);",
        )
        .unwrap();
        let pack: CorrelationPack = serde_json::from_str(CORRELATION_PACK).unwrap();
        for engine in ["Legacy", "Chainsaw"] {
            insert_lead(
                &db,
                engine,
                "T1",
                &pack.rules[0].title,
                "High",
                "host",
                "Example cross-artifact rules",
                "{}",
                &[1],
            )
            .unwrap();
        }
        refresh_vamphunt_rules(&db, &pack).unwrap();
        let engines: String = db
            .query_row(
                "SELECT group_concat(engine) FROM detection_leads",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(engines, "Chainsaw");
        let links: i64 = db
            .query_row("SELECT count(*) FROM detection_lead_events", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(links, 1);
    }

    #[test]
    fn indexed_evtx_links_preserve_host_summary_and_record_boundaries() {
        let db = Connection::open_in_memory().unwrap();
        index_evtx_records(&db).unwrap();
        db.execute_batch(
            "CREATE TABLE events(id INTEGER PRIMARY KEY, artifact_type TEXT, host TEXT, summary TEXT, source_row_id TEXT);
             INSERT INTO events VALUES
             (1,'evtx','DESK','Audit event 4624','Log:142'),
             (2,'evtx','DESK','Audit event 4624','Log:042'),
             (3,'evtx','DESK','Audit event 4634','Log:42'),
             (4,'evtx','OTHER','Audit event 4624','Log:42'),
             (5,'evtx','DESK','Audit event 4624','C:\\Logs\\Security.evtx:42'),
             (6,'evtx','DESK','Audit event 4624','Other:42'),
             (7,'evtx','DESK','Audit event 4624','Log:old');"
        ).unwrap();
        index_evtx_records(&db).unwrap();
        for (host, record, expected) in [
            ("desk", "42", Some(5)),
            ("", "42", Some(4)),
            ("DESK", "042", Some(2)),
            ("DESK", "old", Some(7)),
            ("DESK", "43", None),
            ("other", "142", None),
        ] {
            let event = json!({"Computer":host,"EventID":4624,"RecordID":record});
            assert_eq!(hayabusa_event_id(&db, &event), expected);
        }
    }

    #[test]
    #[ignore = "requires installed YARA-X, Hayabusa, Chainsaw and rule packs"]
    fn installed_engines_scope_synthetic_collections() {
        let root = std::env::var_os("VH_TEST_UPDATES")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .parent()
                    .unwrap()
                    .join("rules")
            });
        let case = std::env::temp_dir().join(format!(
            "vh-scope-{}-{}",
            std::process::id(),
            Utc::now().timestamp_micros()
        ));
        let evidence = case.join("EVIDENCE");
        fs::create_dir_all(evidence.join("linux/etc")).unwrap();
        fs::create_dir_all(evidence.join("win")).unwrap();
        fs::create_dir_all(evidence.join("mac/System/Library/CoreServices")).unwrap();
        fs::write(case.join("case.json"), "{}").unwrap();
        fs::write(evidence.join("win/SYSTEM"), b"regf").unwrap();
        fs::write(evidence.join("linux/etc/os-release"), "NAME=Test\nID=test").unwrap();
        fs::write(
            evidence.join("mac/System/Library/CoreServices/SystemVersion.plist"),
            b"bplist00",
        )
        .unwrap();
        fs::write(evidence.join("readme.txt"), "test").unwrap();
        let checked = evidence_profile(
            case.to_string_lossy().into_owned(),
            evidence.join("win").to_string_lossy().into_owned(),
        )
        .unwrap();
        assert_eq!(checked.system, System::Windows);
        assert!(checked.checked);
        assert_eq!(fs::read_dir(case.join("AUDIT")).unwrap().count(), 0);
        assert!(!case.join("DATABASE/vamphunt.db").exists());
        assert!(evidence_profile(
            case.to_string_lossy().into_owned(),
            case.to_string_lossy().into_owned()
        )
        .is_err());
        let run = |folder: &str, all_yara: bool| {
            let summary = scan_at_root(
                &root,
                &case.to_string_lossy(),
                &evidence.join(folder).to_string_lossy(),
                all_yara,
                false,
                |_| {},
            )
            .unwrap();
            println!(
                "{folder} {:?}, excluded {}, {:?}",
                summary.profile.system, summary.yara.excluded, summary.layers_run
            );
            summary
        };
        for (folder, os, count) in [
            ("win", System::Windows, 16),
            ("linux", System::Linux, 34),
            ("mac", System::MacOS, 49),
            ("readme.txt", System::Unknown, 0),
            ("", System::Mixed, 0),
        ] {
            let summary = run(folder, false);
            assert_eq!(summary.profile.system, os);
            if std::env::var_os("VH_TEST_UPDATES").is_none() || count == 0 {
                assert_eq!(summary.yara.excluded, count)
            } else {
                assert!(summary.yara.excluded > 0)
            }
            for folder in &summary.folders {
                assert!(
                    folder.issues.is_empty(),
                    "{} {:?}",
                    folder.name,
                    folder.issues
                );
            }
            assert_eq!(summary.layers_run, ["YARA-X file scan"]);
        }
        assert_eq!(run("win", true).yara.excluded, 0);
        fs::write(evidence.join("win/demo.EvTx"), b"ElfFile\0").unwrap();
        let events = run("win", false);
        assert_eq!(events.layers_run.len(), 3);
        assert_eq!(events.evtx_files, 1);
        fs::write(evidence.join("disk.mft"), b"FILE").unwrap();
        let mft = run("disk.mft", false);
        assert_eq!(
            mft.layers_run,
            ["YARA-X file scan", "Chainsaw artifact scan"]
        );
        assert!(fs::read_dir(case.join("AUDIT"))
            .unwrap()
            .flatten()
            .any(|entry| entry
                .file_name()
                .to_string_lossy()
                .starts_with("detection-run-")));
        fs::remove_dir_all(case).unwrap();
    }

    #[test]
    fn scan_inputs_includes_mixed_case_logs() {
        let root = std::env::temp_dir().join(format!(
            "vh-files-{}-{}",
            std::process::id(),
            Utc::now().timestamp_micros()
        ));
        fs::create_dir_all(root.join("logs")).unwrap();
        assert!(checked_inputs(&root).is_err());
        let manifest = root.join("evidence-import.json");
        fs::write(&manifest, b"{}").unwrap();
        assert!(checked_inputs(&root).is_err());
        fs::remove_file(manifest).unwrap();
        fs::write(root.join("logs/a.EvTx"), b"ElfFile\0").unwrap();
        fs::write(root.join("b.evtx"), b"ElfFile\0").unwrap();
        fs::write(root.join("c.log"), "").unwrap();
        let scan = checked_inputs(&root).unwrap();
        assert_eq!((scan.files, scan.profile.evtx), (3, 2));
        assert!(scan.evtx_extensions.contains("EvTx"));
        let single = scan_inputs(&root.join("c.log"));
        assert_eq!((single.files, single.profile.evtx), (1, 0));
        assert_eq!(single.profile.system, System::Unknown);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn normalizes_levels() {
        assert_eq!(severity("med"), "Medium");
        assert_eq!(severity("critical"), "Critical");
        assert_eq!(severity_rank("info"), 1);
    }

    #[test]
    fn finds_installed_hayabusa_without_pinning_the_version() {
        let root = std::env::temp_dir().join(format!(
            "vamphunt-engine-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap()
        ));
        let folder = root.join("active/hayabusa-engine");
        fs::create_dir_all(&folder).unwrap();
        assert!(hayabusa_engine(&root).is_none());
        let executable = folder.join("hayabusa-4.1.0-win-x64.exe");
        fs::write(&executable, []).unwrap();
        assert_eq!(hayabusa_engine(&root), Some(executable.clone()));
        fs::remove_file(executable).unwrap();
        fs::remove_dir(&folder).unwrap();
        fs::remove_dir(root.join("active")).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn parses_the_bundled_correlation_pack() {
        let pack: CorrelationPack = serde_json::from_str(CORRELATION_PACK).unwrap();
        assert!(pack.rules.len() >= 29);
        let ids = pack
            .rules
            .iter()
            .map(|rule| rule.id.as_str())
            .collect::<HashSet<_>>();
        assert_eq!(ids.len(), pack.rules.len());
        assert!(pack.rules.iter().all(|rule| !rule.description.is_empty()));
    }

    #[test]
    fn excludes_known_system_store_false_positives() {
        let match_value =
            json!({"document":{"data":{"FullPath":"Windows/WinSxS/component/conhost.exe"}}});
        assert!(chainsaw_quality_excluded(
            "conhost.exe Suspicious Location",
            &match_value
        ));
        let real_lead = json!({"document":{"data":{"FullPath":"Users/Public/conhost.exe"}}});
        assert!(!chainsaw_quality_excluded(
            "conhost.exe Suspicious Location",
            &real_lead
        ));
    }

    #[test]
    fn identifies_double_extensions() {
        let pack: CorrelationPack = serde_json::from_str(CORRELATION_PACK).unwrap();
        let rule = rule_by_kind(&pack, "double_extension").unwrap();
        let parts = "invoice.pdf.exe".split('.').collect::<Vec<_>>();
        assert!(rule.extensions.iter().any(|value| value == "exe"));
        assert!(rule
            .decoy_extensions
            .iter()
            .any(|value| value == parts[parts.len() - 2]));
    }

    #[test]
    fn cross_artifact_rules_keep_the_supporting_events() {
        let root =
            std::env::temp_dir().join(format!("vamphunt-detection-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for folder in ["EVIDENCE", "OUTPUT", "AUDIT", "DATABASE", "PROCESSED"] {
            fs::create_dir_all(root.join(folder)).unwrap();
        }
        fs::write(root.join("case.json"), br#"{"id":"CASE-1"}"#).unwrap();
        let database = root.join("DATABASE/vamphunt.db");
        let db = Connection::open(&database).unwrap();
        db.execute_batch(
            "CREATE TABLE events(
               id INTEGER PRIMARY KEY,timestamp_utc TEXT,artifact_type TEXT,event_type TEXT,
               host TEXT,user TEXT,path TEXT,process TEXT,summary TEXT,parser TEXT,
               source_database TEXT,source_table TEXT,source_row_id TEXT,source_sql_rowid INTEGER);
             INSERT INTO events VALUES(1,'2026-09-01T10:00:00Z','prefetch','program_execution',NULL,NULL,'EVIL.EXE','EVIL.EXE','EVIL.EXE executed','prefetch','prefetch.db','prefetch_data','EVIL.EXE:1',1);
             INSERT INTO events VALUES(2,'2026-09-01T10:01:00Z','shimcache','application_observed',NULL,NULL,'C:\\Users\\Public\\evil.exe','evil.exe','evil.exe observed in Shimcache','shimcache','shimcache.db','shimcache_entries','2',2);
             INSERT INTO events VALUES(3,'2026-09-02T10:00:00Z','recycle_bin','file_deleted',NULL,NULL,'C:\\Users\\Public\\evil.exe',NULL,'evil.exe deleted','recycle-bin','recycle.db','recycle_bin_entries','3',3);",
        ).unwrap();
        drop(db);
        let rules = root.join("missing-rules-directory");
        let inserted = run_correlation_scan_at_root(&rules, &root.display().to_string()).unwrap();
        assert!(inserted >= 3);
        let db = Connection::open(database).unwrap();
        let linked: i64 = db.query_row(
            "SELECT count(*) FROM detection_lead_events link JOIN detection_leads lead ON lead.id=link.lead_id WHERE lead.rule_id IN ('VH-XART-006','VH-XART-007')",
            [], |row| row.get(0),
        ).unwrap();
        assert!(linked >= 4);
        drop(db);
        fs::remove_dir(root.join("EVIDENCE")).unwrap();
        let saved = list_detection_leads(root.display().to_string()).unwrap();
        assert!(saved.len() >= 3);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[ignore = "requires VAMPHUNT_TEST_CASE and VAMPHUNT_TEST_EVIDENCE"]
    fn real_collection_runs_every_detection_layer() {
        let case_path = std::env::var("VAMPHUNT_TEST_CASE").unwrap();
        let evidence_path = std::env::var("VAMPHUNT_TEST_EVIDENCE").unwrap();
        let rules = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("rules");
        let summary_only = std::env::var("VAMPHUNT_SUMMARY_ONLY").is_ok();
        let inputs = scan_inputs(Path::new(&evidence_path));
        let yara = if summary_only {
            0
        } else {
            run_yara_scan_at_root(
                &rules,
                &case_path,
                &evidence_path,
                &inputs,
                false,
                &mut folders::Folders::default(),
                false,
            )
            .unwrap()
            .0
        };
        let hayabusa = if summary_only || inputs.evtx_extensions.is_empty() {
            0
        } else {
            run_hayabusa_scan_at_root(
                &rules,
                &case_path,
                &evidence_path,
                &inputs.evtx_extensions,
                None,
            )
            .unwrap()
        };
        let chainsaw = if summary_only {
            0
        } else {
            run_chainsaw_scan_at_root(&rules, &case_path, &evidence_path, &inputs, None).unwrap()
        };
        let correlations = if summary_only {
            0
        } else {
            run_correlation_scan_at_root(&rules, &case_path).unwrap()
        };
        let db = case_db(&case_path).unwrap();
        let saved: i64 = db
            .query_row("SELECT count(*) FROM detection_leads", [], |row| row.get(0))
            .unwrap();
        let hayabusa_saved: i64 = db
            .query_row(
                "SELECT count(*) FROM detection_leads WHERE engine='Hayabusa/Sigma'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let chainsaw_saved: i64 = db
            .query_row(
                "SELECT count(*) FROM detection_leads WHERE engine='Chainsaw'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        eprintln!(
            "yara={yara} hayabusa={hayabusa} chainsaw={chainsaw} correlations={correlations} saved={saved}"
        );
        let mut groups = db
            .prepare(
                "SELECT engine,title,severity,count(*) FROM detection_leads GROUP BY engine,title,severity ORDER BY engine,count(*) DESC,title",
            )
            .unwrap();
        let rows = groups
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })
            .unwrap();
        for row in rows {
            let (engine, title, level, count) = row.unwrap();
            eprintln!("{engine} | {level} | {count} | {title}");
        }
        drop(groups);
        drop(db);
        let report = crate::reports::generate_html_report(case_path.clone(), vec![], vec![], None)
            .expect("the retained leads should produce a report");
        let html = fs::read_to_string(&report).unwrap();
        eprintln!("report={report}");
        assert!(html.contains("Rule matches requiring review"));
        assert!(html.contains("Windows Defender Real-time Protection Disabled"));
        assert!(html.contains("evtx_events"));
        assert!(
            hayabusa_saved > 0,
            "the EVTX corpus should produce event leads"
        );
        assert!(
            chainsaw_saved > 0,
            "the raw artifact corpus should produce leads"
        );
        assert!(saved > 0);
    }

    #[test]
    #[ignore = "requires VAMPHUNT_TEST_CASE"]
    fn real_collection_runs_artifact_correlations() {
        let case_path = std::env::var("VAMPHUNT_TEST_CASE").unwrap();
        let rules = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("rules");
        let inserted = run_correlation_scan_at_root(&rules, &case_path).unwrap();
        let db = case_db(&case_path).unwrap();
        let saved: i64 = db
            .query_row(
                "SELECT count(*) FROM detection_leads WHERE engine='VampHunt'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        eprintln!("correlations_inserted={inserted} vamphunt_saved={saved}");
        let mut groups = db
            .prepare(
                "SELECT rule_id,title,severity,count(*) FROM detection_leads
                 WHERE engine='VampHunt'
                 GROUP BY rule_id,title,severity ORDER BY rule_id",
            )
            .unwrap();
        let rows = groups
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })
            .unwrap();
        for row in rows {
            let (rule_id, title, severity, count) = row.unwrap();
            eprintln!("{rule_id} | {severity} | {count} | {title}");
        }
        drop(groups);
        let unlinked: i64 = db
            .query_row(
                "SELECT count(*) FROM detection_leads lead
                 WHERE lead.engine='VampHunt'
                   AND NOT EXISTS(SELECT 1 FROM detection_lead_events link WHERE link.lead_id=lead.id)",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            unlinked, 0,
            "every local rule lead must link to parsed evidence"
        );
        assert!(saved > 0);
    }
}

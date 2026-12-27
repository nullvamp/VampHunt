//! Each directory next to the managed packs is a named source. Only data
//! files are staged. All programs and configuration come from active/.
use super::*;
use std::collections::BTreeSet;
use tempfile::TempDir;

#[derive(Default, Serialize)]
pub(super) struct FolderReport {
    pub name: String,
    files: usize,
    pub yara_rules: usize,
    pub excluded: Vec<String>,
    pub matches: usize,
    pub layers: Vec<&'static str>,
    pub issues: Vec<String>,
    pub issue_count: usize,
}

impl FolderReport {
    pub fn record(&mut self, layer: &'static str, result: Result<usize, String>) -> usize {
        match result {
            Ok(count) => {
                self.layers.push(layer);
                count
            }
            Err(e) => {
                self.warn(format!("{layer} — {e}"));
                0
            }
        }
    }

    pub fn warn(&mut self, message: impl ToString) {
        self.issue_count += 1;
        if self.issues.len() < 12 {
            self.issues
                .push(message.to_string().chars().take(400).collect());
        }
    }
}

#[derive(Default)]
pub(super) struct Folder {
    pub report: FolderReport,
    files: Vec<PathBuf>,
    pub yara: Option<PathBuf>,
    pub path_context: bool,
    pub definitions: HashMap<String, String>,
    pub sigma: Option<PathBuf>,
    pub chainsaw: Option<PathBuf>,
    pub correlations: Vec<CorrelationRule>,
    pub yaml_ids: HashMap<String, String>,
}

#[derive(Default)]
pub(super) struct Folders {
    // The snapshot lives for exactly one manual scan, including error paths.
    temp: Option<TempDir>,
    pub entries: Vec<Folder>,
}

fn is_link(entry: &walkdir::DirEntry) -> bool {
    if entry.path_is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // Includes Windows junctions.
        if entry
            .metadata()
            .is_ok_and(|m| m.file_attributes() & 0x400 != 0)
        {
            return true;
        }
    }
    false
}

fn extension_of(path: &Path) -> String {
    path.extension()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase()
}

impl Folders {
    pub fn discover(root: &Path) -> Self {
        let mut entries = Vec::new();
        for (path, name) in crate::updates::managed_yara() {
            let file = root.join("active").join(path).join("rules.yar");
            if file.is_file() && !file.is_symlink() {
                let mut folder = Folder::default();
                folder.report.name = name.to_owned();
                folder.path_context =
                    path == "feeds/signature-base" && file.with_file_name("path-context").is_file();
                folder.report.files = 1;
                folder.files.push(file);
                entries.push(folder);
            }
        }
        for dir in WalkDir::new(root)
            .min_depth(1)
            .max_depth(1)
            .sort_by_file_name()
            .into_iter()
            .flatten()
        {
            if !dir.file_type().is_dir() || is_link(&dir) {
                continue;
            }
            let name = dir.file_name().to_string_lossy().into_owned();
            if matches!(
                name.to_ascii_lowercase().as_str(),
                "active" | "cache" | "vamphunt" | ".git"
            ) {
                continue;
            }
            let mut folder = Folder::default();
            folder.report.name = name;
            for item in WalkDir::new(dir.path())
                .min_depth(1)
                .sort_by_file_name()
                .into_iter()
                .filter_entry(|e| !is_link(e) && e.file_name() != ".git")
            {
                match item {
                    Ok(file)
                        if file.file_type().is_file()
                            && matches!(
                                extension_of(file.path()).as_str(),
                                "yar" | "yara" | "yml" | "yaml" | "json"
                            ) =>
                    {
                        folder.files.push(file.into_path())
                    }
                    Err(e) => folder.report.warn(e),
                    _ => {}
                }
            }
            folder.report.files = folder.files.len();
            if folder.report.files > 0 || folder.report.issue_count > 0 {
                entries.push(folder);
            }
        }
        Self {
            temp: None,
            entries,
        }
    }

    pub fn reports(self) -> Vec<FolderReport> {
        self.entries.into_iter().map(|f| f.report).collect()
    }

    pub fn prepare(&mut self, profile: &EvidenceProfile, all_yara: bool) {
        if self.entries.is_empty() {
            return;
        }
        let dir = match tempfile::Builder::new().prefix("vh-rules-").tempdir() {
            Ok(dir) => dir,
            Err(e) => {
                for folder in &mut self.entries {
                    folder.report.warn(format!("Could not stage rules. {e}"));
                }
                return;
            }
        };
        for (i, folder) in self.entries.iter_mut().enumerate() {
            let location = dir.path().join(format!("pack{i}"));
            let mut yara = super::folder_yara::Pack::default();
            for (n, path) in std::mem::take(&mut folder.files).iter().enumerate() {
                let result = fs::read_to_string(path)
                    .map_err(|e| e.to_string())
                    .and_then(|text| {
                        let text = text.trim_start_matches('\u{feff}');
                        match extension_of(path).as_str() {
                            "yar" | "yara" => yara.add(text),
                            "yml" | "yaml" => folder.stage_yaml(text, &location, n, profile),
                            "json" => folder.add_json(path, text),
                            _ => Ok(()),
                        }
                    });
                if let Err(e) = result {
                    folder.report.warn(format!(
                        "{} — {e}",
                        path.file_name().unwrap_or_default().to_string_lossy()
                    ));
                }
            }
            let os = if all_yara {
                None
            } else {
                profile.yara_os().ok()
            };
            let source = yara.select(folder, os);
            if folder.report.yara_rules > 0 {
                let path = location.with_extension("yar");
                match fs::write(&path, source) {
                    Ok(()) => folder.yara = Some(path),
                    Err(e) => folder.report.warn(e),
                }
            }
        }
        self.temp = Some(dir);
    }
}

impl Folder {
    fn stage_yaml(
        &mut self,
        text: &str,
        root: &Path,
        n: usize,
        profile: &EvidenceProfile,
    ) -> Result<(), String> {
        let doc: serde_yaml_ng::Value = serde_yaml_ng::from_str(text).map_err(|e| e.to_string())?;
        let Some(title) = doc["title"].as_str() else {
            return Ok(());
        };
        if !matches!(
            doc["level"]
                .as_str()
                .map(str::to_ascii_lowercase)
                .as_deref(),
            Some("medium" | "high" | "critical")
        ) || matches!(
            doc["status"]
                .as_str()
                .map(str::to_ascii_lowercase)
                .as_deref(),
            Some("deprecated" | "unsupported")
        ) {
            return Ok(());
        }
        let (dir, id) = if let Some(kind) = doc["kind"].as_str() {
            let eligible = match kind {
                "evtx" => profile.evtx + profile.evt > 0,
                "mft" => profile.mft > 0,
                _ => return Err(format!("Unsupported artifact kind {kind}")),
            };
            if !eligible {
                return Ok(());
            }
            let group = doc["group"].as_str().ok_or("Missing Chainsaw group")?;
            (
                self.chainsaw.get_or_insert_with(|| root.join("chainsaw")),
                stable_rule_id("CHAINSAW", group, title),
            )
        } else {
            if doc["detection"].is_null() {
                return Err("Missing Sigma detection".into());
            }
            if profile.evtx == 0
                || doc["logsource"]["product"]
                    .as_str()
                    .is_some_and(|product| !product.eq_ignore_ascii_case("windows"))
            {
                return Ok(());
            }
            let id = doc["id"]
                .as_str()
                .filter(|v| !v.is_empty())
                .ok_or("Missing Sigma rule ID")?;
            (
                self.sigma.get_or_insert_with(|| root.join("sigma")),
                id.to_owned(),
            )
        };
        if self.yaml_ids.contains_key(&id) {
            return Err(format!("Duplicate rule ID {id} in this folder"));
        }
        fs::create_dir_all(&*dir).map_err(|e| e.to_string())?;
        fs::write(dir.join(format!("{n}.yml")), text).map_err(|e| e.to_string())?;
        self.yaml_ids.insert(
            id,
            digest(&serde_yaml_ng::to_string(&doc).map_err(|e| e.to_string())?),
        );
        Ok(())
    }

    fn add_json(&mut self, path: &Path, text: &str) -> Result<(), String> {
        // Other downloaded JSON files (manifests, schemas, etc.) are not rules.
        if !path
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case("correlations.json"))
            && !(text.contains("\"rules\"") && text.contains("\"kind\""))
        {
            return Ok(());
        }
        let pack: CorrelationPack = serde_json::from_str(text).map_err(|e| e.to_string())?;
        let supported: CorrelationPack =
            serde_json::from_str(CORRELATION_PACK).map_err(|e| e.to_string())?;
        for mut rule in pack.rules {
            let kind = rule.kind.as_str();
            if !supported.rules.iter().any(|r| r.kind == kind)
                || rule.id.is_empty()
                || rule.title.is_empty()
                || severity_rank(&rule.severity) == 0
                || !(0..=5256000).contains(&rule.window_minutes)
                || self.correlations.iter().any(|r| {
                    display_id(&r.id) == rule.id
                        || (r.kind == kind
                            && !matches!(
                                kind,
                                "named_file"
                                    | "double_extension"
                                    | "system_binary_location"
                                    | "user_writable_executable"
                            ))
                })
            {
                self.report.warn(format!(
                    "Invalid, duplicate or unsupported correlation {} ({kind})",
                    rule.id
                ));
                continue;
            }
            rule.folder = Some(self.report.name.clone());
            rule.id = storage_id(
                &rule.id,
                &digest(&serde_json::to_string(&rule).map_err(|e| e.to_string())?),
            );
            self.correlations.push(rule);
        }
        Ok(())
    }
}

pub(super) fn yaml_id(folder: Option<&Folder>, id: &str) -> Result<String, String> {
    match folder {
        None => Ok(id.to_owned()),
        Some(f) => f
            .yaml_ids
            .get(id)
            .map(|key| storage_id(id, key))
            .ok_or_else(|| format!("Rule {id} was not found in {}", f.report.name)),
    }
}

pub(super) fn digest(text: &str) -> String {
    format!(
        "{:x}",
        Sha256::digest(text.replace("\r\n", "\n").trim().as_bytes())
    )
}

// Keep the existing unique index and all prior lead IDs/links. A definition
// suffix is only used for storage, never displayed as part of the rule ID.
const MARKER: &str = "#vh-definition=";
pub(super) fn storage_id(id: &str, fingerprint: &str) -> String {
    format!("{id}{MARKER}{fingerprint}")
}

pub(crate) fn display_id(id: &str) -> &str {
    id.rsplit_once(MARKER)
        .filter(|(_, hash)| hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
        .map_or(id, |(name, _)| name)
}

pub(super) fn merge_sources(
    db: &Connection,
    engine: &str,
    id: &str,
    target: &str,
    source: &str,
) -> Result<(), String> {
    let (lead, old): (i64, String) = db
        .query_row(
            "SELECT id,source FROM detection_leads WHERE engine=?1 AND rule_id=?2 AND target=?3",
            params![engine, id, target],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| e.to_string())?;
    // A vertical bar is forbidden in Windows directory names.
    let names = old
        .split(" | ")
        .chain(source.split(" | "))
        .collect::<BTreeSet<_>>();
    let joined = names.into_iter().collect::<Vec<_>>().join(" | ");
    if old != joined {
        db.execute("UPDATE detection_leads SET source=?1,
            raw=CASE WHEN engine='YARA-X' AND json_valid(raw) THEN json_set(raw, '$.namespace',?1) ELSE raw END
            WHERE id=?2", params![joined, lead]).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{atomic::AtomicBool, Arc};

    #[test]
    fn discovery_is_recursive_and_skips_managed_folders() {
        let root = tempfile::tempdir().unwrap();
        for name in [
            "AcTive", "cache", "vamphunt", ".git", "ELK-Yara", "Team two",
        ] {
            let nested = root.path().join(name).join("yara/rules");
            fs::create_dir_all(&nested).unwrap();
            fs::write(nested.join("probe.YARA"), "rule Test {condition:true}").unwrap();
            fs::write(nested.join("ignore.exe"), "unrelated").unwrap();
        }
        let mut f = Folders::discover(root.path());
        assert_eq!(f.entries.len(), 2);
        f.prepare(&EvidenceProfile::default(), false);
        for folder in &f.entries {
            assert_eq!(folder.report.files, 1);
            assert_eq!(folder.report.yara_rules, 1);
            assert!(folder.yara.as_ref().unwrap().is_file());
        }
        let path = f.entries[0].yara.clone().unwrap();
        drop(f);
        assert!(!path.exists());
    }

    #[test]
    fn yaml_and_correlation_route_by_contents() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("Example");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("sigma.YML"),"title: Login\nid: abc\nlevel: medium\nlogsource:\n  product: windows\ndetection:\n  condition: test\n").unwrap();
        fs::write(
            dir.join("chain.yaml"),
            "title: Test\ngroup: Sample\nlevel: high\nkind: mft\n",
        )
        .unwrap();
        fs::write(dir.join("bad.yml"), "title: [oops\n").unwrap();
        fs::write(dir.join("correlations.json"), CORRELATION_PACK).unwrap();
        let mut p = EvidenceProfile::default();
        p.observe(Path::new("log.evtx"), b"ElfFile\0");
        p.observe(Path::new("$MFT"), b"FILE");
        p.finish();
        let mut folders = Folders::discover(root.path());
        folders.prepare(&p, false);
        let f = &folders.entries[0];
        assert!(f.sigma.as_ref().unwrap().is_dir());
        assert!(f.chainsaw.as_ref().unwrap().is_dir());
        assert_eq!(f.report.issue_count, 1, "{:?}", f.report.issues);
        let bundled: CorrelationPack = serde_json::from_str(CORRELATION_PACK).unwrap();
        assert_eq!(f.correlations.len(), bundled.rules.len());
        assert!(f.correlations.iter().any(|r|r.kind=="psreadline_command"));
        assert_eq!(f.correlations[0].folder.as_deref(), Some("Example"));
    }

    #[test]
    fn saved_searches_keep_both_sources_and_separate_changed_definitions() {
        let case = tempfile::tempdir().unwrap();
        fs::write(case.path().join("case.json"), "{}").unwrap();
        fs::create_dir(case.path().join("EVIDENCE")).unwrap();
        let path = case.path().display().to_string();
        let db = case_db(&path).unwrap();
        for (source, content) in [
            ("ELK-Yara", "a"),
            ("Another feed", "a"),
            ("Another feed", "a"),
            ("Third", "b"),
        ] {
            insert_lead(
                &db,
                "YARA-X",
                &storage_id("RuleA", &digest(content)),
                "Detected",
                "High",
                "target",
                source,
                "{}",
                &[],
            )
            .unwrap();
        }
        drop(db);
        let rows = list_detection_leads(path.clone()).unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| r.rule_id == "RuleA"));
        for name in ["elk-yara", "another feed"] {
            let filter = crate::leads::Filter {
                search: name.into(),
                severity: "All".into(),
                page: 0,
                ..Default::default()
            };
            let page = serde_json::to_value(
                crate::leads::detection_page(
                    path.clone(),
                    filter,
                    Arc::new(AtomicBool::new(false)),
                )
                .unwrap(),
            )
            .unwrap();
            assert_eq!(page["total"], 1);
            assert_eq!(page["rows"][0]["rule_id"], "RuleA");
            assert_eq!(page["rows"][0]["source"], "Another feed | ELK-Yara");
        }
    }

    #[test]
    #[ignore = "requires installed YARA-X, runs on synthetic paths"]
    fn scanner_supplies_preserved_paths_only() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("rules");
        let case = temp.path().join("case");
        let ev = case.join("EVIDENCE");
        let managed = root.join("active/feeds/signature-base");
        let engine = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("rules/active/yara-x/yr.exe");
        for dir in [
            root.join("active/yara-x"),
            root.join("active/yara-core/packages/core"),
            managed.clone(),
            ev.join("host/var/log"),
            ev.join("host/ScreenConnect/App_Data/Users"),
            ev.join("elsewhere"),
        ] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::copy(engine, root.join("active/yara-x/yr.exe")).unwrap();
        fs::write(
            root.join("active/yara-core/packages/core/yara-rules-core.yar"),
            "rule Never { condition: false }",
        )
        .unwrap();
        fs::write(managed.join("path-context"), "1").unwrap();
        fs::write(managed.join("rules.yar"),r#"
          rule EXPL_Citrix_Netscaler_ADC_ForensicArtifacts_Test {condition: filepath == "/var/log" and filename == "bash.log"}
          rule SUSP_ScreenConnect_Test {condition: filepath contains "\\ScreenConnect\\App_Data\\" and filename == "name.txt"}
        "#).unwrap();
        fs::write(case.join("case.json"), "{}").unwrap();
        for f in [
            "host/var/log/bash.log",
            "elsewhere/bash.log",
            "host/ScreenConnect/App_Data/Users/name.txt",
            "elsewhere/name.txt",
        ] {
            fs::write(ev.join(f), "Example").unwrap();
        }
        let result = scan_at_root(
            &root,
            &case.to_string_lossy(),
            &ev.to_string_lossy(),
            false,
            false,
            |_| {},
        )
        .unwrap();
        assert!(
            result.folders[0].issues.is_empty(),
            "{:?}",
            result.folders[0].issues
        );
        assert_eq!(result.total_new_leads, 2);
        assert!(list_detection_leads(case.to_string_lossy().into_owned())
            .unwrap()
            .iter()
            .all(|l| !l.target.contains("elsewhere")));
    }
    #[test]
    #[ignore = "requires the installed YARA-X binary"]
    fn installed_yara_folder_scans() {
        let temp = tempfile::tempdir().unwrap();
        let case = temp.path().join("case");
        let evidence = case.join("EVIDENCE");
        let root = temp.path().join("rules");
        let engine = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("rules/active/yara-x/yr.exe");
        fs::create_dir_all(root.join("active/yara-x")).unwrap();
        fs::copy(engine, root.join("active/yara-x/yr.exe")).unwrap();
        let core = root.join("active/yara-core/packages/core");
        fs::create_dir_all(&core).unwrap();
        fs::write(
            core.join("yara-rules-core.yar"),
            "rule BuiltIn { condition: true }",
        )
        .unwrap();
        fs::create_dir_all(&evidence).unwrap();
        fs::write(case.join("case.json"), "{}").unwrap();
        fs::write(evidence.join("SYSTEM"), "regf").unwrap();
        let first = root.join("ELK-Yara/any/nested");
        fs::create_dir_all(&first).unwrap();
        let sample =
            r#"rule Sample { meta: os = "windows" threat_name = "Example" condition: true }"#;
        fs::write(first.join("Example.YAR"), sample).unwrap();
        fs::write(
            first.join("Linux.yara"),
            r#"rule LinuxSample { meta: os="linux" condition: true }"#,
        )
        .unwrap();
        fs::write(first.join("bad.yar"), "rule Broken { condition: }").unwrap();
        fs::write(
            first.join("bad-ref.yar"),
            "rule BrokenRef { condition: no_such_rule }",
        )
        .unwrap();
        let path = case.display().to_string();
        let run =
            |all| scan_at_root(&root, &path, &evidence.display().to_string(), all, false, |_| {}).unwrap();
        let initial = run(false);
        assert_eq!(initial.total_new_leads, 2);
        assert_eq!(
            initial.folders[0].issue_count, 2,
            "{:?}",
            initial.folders[0].issues
        );
        assert_eq!(initial.folders[0].excluded, ["LinuxSample"]);
        let second = root.join("Team two");
        fs::create_dir(&second).unwrap();
        fs::write(second.join("core-copy.yar"), "rule BuiltIn{condition:true}").unwrap();
        fs::write(second.join("test.yar"), sample).unwrap();
        let third = root.join("Third");
        fs::create_dir(&third).unwrap();
        fs::write(
            third.join("test.yar"),
            "rule Sample { condition: filesize > 1 }",
        )
        .unwrap();
        assert_eq!(run(false).total_new_leads, 1);
        assert_eq!(run(true).total_new_leads, 1);
        assert_eq!(run(false).total_new_leads, 0);
        let saved = list_detection_leads(path).unwrap();
        assert_eq!(saved.len(), 4);
        assert!(saved.iter().any(|l| l.title == "Example"
            && l.rule_id == "Sample"
            && l.source == "ELK-Yara | Team two"));
        assert!(saved
            .iter()
            .any(|l| l.rule_id == "Sample" && l.source == "Third"));
        assert!(saved
            .iter()
            .any(|l| l.rule_id == "BuiltIn" && l.source == "Team two | YARA Forge Core"));
    }
}

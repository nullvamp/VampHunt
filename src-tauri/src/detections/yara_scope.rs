use crate::platform::EvidenceProfile;
use chrono::Utc;
use serde::Serialize;
use std::{
    collections::HashSet,
    fs,
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Clone, Serialize)]
pub(super) struct Selection {
    pub excluded: usize,
    pub excluded_rules: Vec<String>,
    pub reason: &'static str,
}

impl Selection {
    fn full(reason: &'static str) -> Self {
        Self {
            excluded: 0,
            excluded_rules: Vec::new(),
            reason,
        }
    }
}

// YARA-X's tag option filters output, not execution. Pass a scoped source
// file to the compiler and leave the installed pack and evidence untouched.
pub(super) struct ScopedRules {
    path: PathBuf,
    temporary: bool,
    pub selection: Selection,
}

impl Drop for ScopedRules {
    fn drop(&mut self) {
        if self.temporary {
            let _ = fs::remove_file(&self.path);
        }
    }
}

impl ScopedRules {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn prepare(
        engine: &Path,
        pack: &Path,
        profile: &EvidenceProfile,
        all_yara: bool,
    ) -> Result<Self, String> {
        let full = |reason| {
            Ok(Self {
                path: pack.to_owned(),
                temporary: false,
                selection: Selection::full(reason),
            })
        };
        if all_yara {
            return full("Full pack requested");
        }
        let os = match profile.yara_os() {
            Ok(os) => os,
            Err(reason) => return full(reason),
        };
        let Ok(source) = fs::read_to_string(pack) else {
            return full("Unrecognized rule source");
        };
        let Some(deps) = super::engine_command(engine)
            .arg("deps")
            .arg(pack)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8(o.stdout).ok())
        else {
            return full("Rule dependencies could not be verified");
        };
        let Some((selected, excluded)) = select_forge_rules(&source, &deps, os) else {
            return full("Unrecognized rule or dependency format");
        };
        if excluded.is_empty() {
            return full("No explicit OS mismatches");
        }
        let path = std::env::temp_dir().join(format!(
            "vamphunt-{}-{}.yar",
            std::process::id(),
            Utc::now().timestamp_micros()
        ));
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)
            .map_err(|e| format!("Cannot create the scoped YARA pack: {e}"))?;
        let rules = Self {
            path,
            temporary: true,
            selection: Selection {
                excluded: excluded.len(),
                excluded_rules: excluded,
                reason: "Excluded explicit OS mismatches",
            },
        };
        let result = file.write_all(selected.as_bytes());
        drop(file);
        result.map_err(|e| format!("Cannot write the scoped YARA pack: {e}"))?;
        Ok(rules)
    }
}

// Accept only the canonical Forge layout and a matching YARA-X dependency
// listing. Retain imports, comments, private helpers and all referenced rules.
// If either format changes, return None so the caller scans the original pack.
fn select_forge_rules(source: &str, deps: &str, os: &str) -> Option<(String, Vec<String>)> {
    let mut names = HashSet::new();
    let mut referenced = HashSet::new();
    for line in deps.lines().map(str::trim).filter(|s| !s.is_empty()) {
        if let Some((_, dep)) = line.rsplit_once("─ ") {
            if !dep.starts_with("mod: ") {
                referenced.insert(dep);
            }
        } else if !names.insert(line) {
            return None;
        }
    }
    if names.is_empty() || !referenced.is_subset(&names) {
        return None;
    }
    let mut selected = String::with_capacity(source.len());
    let mut excluded = Vec::new();
    for block in source.split_inclusive("\n}\n") {
        let (prefix, body) = block.split_once("\n{\n\tmeta:\n")?;
        let (before, declaration) = prefix.rsplit_once('\n').unwrap_or(("", prefix));
        let public = declaration.starts_with("rule ");
        let name = declaration
            .strip_prefix("private ")
            .unwrap_or(declaration)
            .strip_prefix("rule ")?
            .split_whitespace()
            .next()?;
        if !names.remove(name) || !block.ends_with("\n}\n") {
            return None;
        }
        let meta = body.split_once("\n\tcondition:\n")?.0;
        let mut labels = meta
            .lines()
            .take_while(|line| *line != "\tstrings:")
            .filter_map(|line| line.strip_prefix("\t\tos = \"")?.strip_suffix('"'));
        let mismatch = labels.next().is_some_and(|label| {
            label
                .split(',')
                .all(|v| matches!(v, "win" | "linux" | "darwin") && v != os)
        }) && labels.next().is_none();
        if public && !referenced.contains(name) && mismatch {
            excluded.push(name.to_owned());
            selected.push_str(before);
            selected.push('\n');
        } else {
            selected.push_str(block);
        }
    }
    names.is_empty().then_some((selected, excluded))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_generic_cross_platform_and_referenced_rules() {
        let mut source = String::from("import \"pe\"\n");
        for (name, os) in [
            ("win_only", "win"),
            ("both", "win,linux"),
            ("other", "linux"),
            ("helper", "linux"),
            ("unknown", "android"),
            ("shared", "all"),
            ("generic", ""),
        ] {
            source.push_str(&format!(
                "rule {name}\n{{\n\tmeta:\n\t\tos = \"{os}\"\n\tcondition:\n\t\ttrue\n}}\n"
            ));
        }
        let deps =
            "win_only\n ├─ helper\n └─ mod: pe\nboth\nother\nhelper\nunknown\nshared\ngeneric\n";
        let (filtered, excluded) = select_forge_rules(&source, deps, "win").unwrap();
        assert_eq!(excluded, ["other"]);
        assert!(filtered.starts_with("import \"pe\""));
        assert!(!filtered.contains("rule other"));
        assert!(filtered.contains("rule helper"));
        assert!(select_forge_rules(&source, "other", "win").is_none());
        assert!(select_forge_rules(&source, &format!("{deps} └─ missing\n"), "win").is_none());
        assert!(select_forge_rules(&source.replace("\tmeta:", "  meta:"), deps, "win").is_none());
    }
}

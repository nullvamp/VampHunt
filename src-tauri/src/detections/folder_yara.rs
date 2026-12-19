//! Read actual YARA syntax so braces in patterns, comments and strings do
//! not affect rule boundaries. Each folder becomes one YARA-X namespace.
use super::folders::Folder;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    ops::Range,
};
use yara_x_parser::{
    ast::{Item, MetaValue, RuleFlags, AST},
    cst::{Event, SyntaxKind::*},
    Parser,
};

#[derive(Default)]
pub(super) struct Pack {
    files: Vec<String>,
    rules: Vec<Definition>,
    references: HashSet<String>,
}

struct Definition {
    file: usize,
    span: Range<usize>,
    name: String,
    fingerprint: String,
    os: Vec<String>,
    private: bool,
    global: bool,
    references: HashSet<String>,
}

fn mismatch(labels: &[String], os: &str) -> bool {
    !labels.is_empty()
        && labels.iter().all(|label| {
            label.split([',', ';', '|', '/']).all(|s| {
                match s.trim().to_ascii_lowercase().as_str() {
                    "windows" | "win" | "win32" | "win64" => os != "win",
                    "linux" => os != "linux",
                    "macos" | "mac" | "osx" | "darwin" => os != "darwin",
                    _ => false,
                }
            })
        })
}

impl Pack {
    pub fn add(&mut self, text: &str) -> Result<(), String> {
        let mut spans = Vec::new();
        let mut references = HashSet::new();
        let mut condition = false;
        let mut digest = Sha256::new();
        let mut in_rule = false;
        let parser = Parser::new(text.as_bytes()).inspect(|event| match event {
            Event::Begin {
                kind: RULE_DECL, ..
            } => {
                in_rule = true;
                digest = Sha256::new();
            }
            Event::End {
                kind: RULE_DECL,
                span,
            } => {
                in_rule = false;
                spans.push((
                    span.range(),
                    format!("{:x}", digest.finalize_reset()),
                    std::mem::take(&mut references),
                ));
            }
            Event::Begin {
                kind: CONDITION_BLK,
                ..
            } => condition = true,
            Event::End {
                kind: CONDITION_BLK,
                ..
            } => condition = false,
            Event::Token {
                kind: COMMENT | WHITESPACE | NEWLINE,
                ..
            } => {}
            Event::Token { kind, span } if in_rule => {
                let token = &text[span.range()];
                digest.update(token.as_bytes());
                digest.update([0]);
                if condition && *kind == IDENT {
                    references.insert(token.to_owned());
                }
            }
            _ => {}
        });
        let ast = AST::new(text.as_bytes(), parser);
        if let Some(error) = ast.errors().first() {
            return Err(format!("YARA syntax error {error:?}"));
        }
        if ast.items().any(|item| matches!(item, Item::Include(_))) {
            return Err("Use self-contained YARA files. External includes are disabled".into());
        }
        if spans.len() != ast.rules().count() {
            return Err("Could not identify YARA rule boundaries".into());
        }
        for (rule, (span, fingerprint, references)) in ast.rules().zip(spans) {
            self.references.extend(references.iter().cloned());
            let os = rule
                .meta
                .iter()
                .flatten()
                .filter(|m| m.identifier.name.eq_ignore_ascii_case("os"))
                .map(|m| match &m.value {
                    MetaValue::String((v, _)) => v.to_string(),
                    _ => String::new(),
                })
                .collect();
            self.rules.push(Definition {
                file: self.files.len(),
                span,
                fingerprint,
                os,
                references,
                name: rule.identifier.name.to_owned(),
                private: rule.flags.contains(RuleFlags::Private),
                global: rule.flags.contains(RuleFlags::Global),
            });
        }
        self.files.push(text.to_owned());
        Ok(())
    }

    // Include only a rule's own transitive dependencies and global guards.
    // Unrelated rules in another folder must not change its identity.
    fn fingerprints(&self) -> HashMap<String, String> {
        let mut by_name = HashMap::new();
        let mut guards = Vec::new();
        for rule in &self.rules {
            by_name.entry(&rule.name).or_insert(rule);
            if rule.global {
                guards.push(&rule.name);
            }
        }
        let mut result = HashMap::new();
        for rule in self.rules.iter().filter(|r| !r.private) {
            let mut pending = guards.clone();
            pending.push(&rule.name);
            let mut seen = std::collections::BTreeSet::new();
            while let Some(name) = pending.pop() {
                if let Some(def) = by_name.get(name) {
                    if seen.insert(&def.fingerprint) {
                        pending.extend(def.references.iter());
                    }
                }
            }
            let mut fingerprint = Sha256::new();
            for hash in seen {
                fingerprint.update(hash.as_bytes());
            }
            result
                .entry(rule.name.clone())
                .or_insert_with(|| format!("{:x}", fingerprint.finalize()));
        }
        result
    }

    pub fn select(mut self, folder: &mut Folder, os: Option<&str>) -> String {
        let mut omit = Vec::new();
        let mut seen = HashMap::new();
        let mut fingerprints = self.fingerprints();
        for rule in &self.rules {
            if let Some(first) = seen.get(&rule.name) {
                if *first != &rule.fingerprint {
                    folder.report.warn(format!(
                        "Duplicate ID {} in one folder. Only the first definition was used",
                        rule.name
                    ));
                }
                omit.push(rule);
                continue;
            }
            seen.insert(&rule.name, &rule.fingerprint);
            if rule.private {
                continue;
            }
            if !rule.global
                && !self.references.contains(&rule.name)
                && os.is_some_and(|os| mismatch(&rule.os, os))
            {
                folder.report.excluded.push(rule.name.clone());
                omit.push(rule);
                continue;
            }
            if let Some(hash) = fingerprints.remove(&rule.name) {
                folder.definitions.insert(rule.name.clone(), hash);
            }
            folder.report.yara_rules += 1;
        }
        for rule in omit.into_iter().rev() {
            self.files[rule.file].replace_range(rule.span.clone(), "\n");
        }
        self.files.join("\n")
    }
}

pub(super) fn core_fingerprints(path: &std::path::Path) -> HashMap<String, String> {
    let mut pack = Pack::default();
    if std::fs::read_to_string(path).is_ok_and(|text| pack.add(&text).is_ok()) {
        pack.fingerprints()
    } else {
        HashMap::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scopes_rules_by_metadata_and_preserves_helpers() {
        let mut pack = Pack::default();
        pack.add(r#"import "pe"
            rule Foreign { meta: os = "linux" condition: true }
            private rule Helper { meta: os = "linux" condition: true }
            rule Referenced { meta: os = "linux" condition: true }
            rule Native { meta: os = "Windows" strings: $a = "}" condition: $a and Helper and Referenced }
            rule Multi { meta: os = "linux,win" condition: true }
            rule Unknown { meta: os = "other" condition: true }"#).unwrap();
        let mut folder = Folder::default();
        let selected = pack.select(&mut folder, Some("win"));
        assert_eq!(folder.report.excluded, ["Foreign"]);
        assert_eq!(folder.report.yara_rules, 4);
        assert!(selected.contains("private rule Helper"));
        assert!(!selected.contains("rule Foreign"));
        assert!(AST::from(selected.as_str()).errors().is_empty());
    }

    #[test]
    fn fingerprint_ignores_formatting_but_not_changed_conditions() {
        let fingerprint = |text: &str| {
            let mut p = Pack::default();
            p.add(text).unwrap();
            let mut folder = Folder::default();
            p.select(&mut folder, None);
            folder.definitions["Sample"].clone()
        };
        let original = fingerprint("rule Sample { condition: true }");
        assert_eq!(
            original,
            fingerprint("// Example\nrule Sample{condition: /* word */ true}")
        );
        assert_ne!(original, fingerprint("rule Sample{condition:false}"));
        assert_ne!(
            fingerprint("private rule X {condition:true} rule Sample{condition:X}"),
            fingerprint("private rule X {condition:false} rule Sample{condition:X}")
        );
        assert_eq!(
            original,
            fingerprint(
                "private rule X {condition:true} rule B {condition:X} rule Sample{condition:true}"
            )
        );
        assert!(Pack::default().add("include \"outside.yar\"").is_err());
    }
}

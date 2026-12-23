//! Read-only presentation of the saved engine output, shared by the UI and HTML export.
use serde::Serialize;
use serde_json::Value;

// Larger sources still have a complete raw view. Never parse a JSON fragment.
pub const MAX_CHARS: usize = 131_072;
const MAX_FIELDS: usize = 192;

#[derive(Default, Serialize, Debug)]
pub struct Details {
    pub reason: String,
    pub sections: Vec<Section>,
    pub records: Vec<Record>,
    pub more: bool,
}

#[derive(Serialize, Debug)]
pub struct Section {
    pub title: String,
    pub fields: Vec<(String, String)>,
}

#[derive(Serialize, Debug)]
pub struct Record {
    pub database: String,
    pub table: String,
    pub row: String,
}

fn text(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        _ => v.to_string(),
    }
}

fn label(key: &str) -> String {
    match key {
        "key" => "Key path".into(),
        "frn" => "File reference number".into(),
        "event_id" => "Event ID".into(),
        "rowid" => "Row ID".into(),
        "source_row_id" => "Source row ID".into(),
        "os" => "OS".into(),
        "ip" => "IP".into(),
        "remote_ip" => "Remote IP".into(),
        "pid" => "Process ID".into(),
        "container_id" => "Container ID".into(),
        "identity_confidence" => "Container identity".into(),
        "identity_checks" => "Evidence checked".into(),
        "pid_mode" => "PID namespace".into(),
        "sample_processes" => "Processes in the saved cgroup".into(),
        "cgroup_file" => "Cgroup file".into(),
        "only_show_in" => "Only show in".into(),
        "not_show_in" => "Do not show in".into(),
        "uid" => "User ID".into(),
        "time_utc" => "Time (UTC)".into(),
        "descriptor" => "File descriptor".into(),
        "descriptor_source" => "Descriptor file".into(),
        "run_as" => "Run as".into(),
        "reported_sha256" => "SHA-256 reported by Defender".into(),
        "detection_id" => "Detection ID".into(),
        "tracking_id" => "Tracking ID".into(),
        "threat_id" => "Threat ID".into(),
        "service_dll" => "Service DLL".into(),
        "tracking_start_utc" => "Tracking start (UTC)".into(),
        "key_written_utc" => "Key last written (UTC)".into(),
        "EntryId" => "Entry ID".into(),
        "EventID" => "Event ID".into(),
        "RecordID" => "Record ID".into(),
        "FullPath" => "Full path".into(),
        _ => {
            let mut out = String::new();
            let mut lower = false;
            for c in key.chars() {
                if c == '_' {
                    out.push(' ');
                } else if out.is_empty() {
                    out.extend(c.to_uppercase());
                } else {
                    if lower && c.is_ascii_uppercase() {
                        out.push(' ');
                    }
                    out.push(c);
                }
                lower = c.is_ascii_lowercase();
            }
            out
        }
    }
}

struct Builder {
    view: Details,
    left: usize,
}

impl Builder {
    fn group(&mut self, title: &str, fields: Vec<(String, String)>) {
        if fields.is_empty() {
            return;
        }
        let mut fields = fields;
        if fields.len() > self.left {
            fields.truncate(self.left);
            self.view.more = true;
        }
        if !fields.is_empty() {
            self.left -= fields.len();
            self.view.sections.push(Section {
                title: title.into(),
                fields,
            });
        }
    }

    // Prefer the identifying fields. Preserve unfamiliar engine fields, including
    // nested event data, without depending on a particular collection version.
    fn object(&mut self, title: &str, value: &Value, first: &[&str], omit: &[&str]) {
        if self.left == 0 {
            self.view.more = true;
            return;
        }
        let Some(map) = value.as_object() else {
            if let Some(rows) = value.as_array() {
                if rows.iter().any(Value::is_object) {
                    for (i, row) in rows.iter().enumerate() {
                        if self.left == 0 {
                            self.view.more = true;
                            break;
                        }
                        self.object(&format!("{title} {}", i + 1), row, first, omit);
                    }
                    return;
                }
            }
            if !value.is_null() && !value.as_array().is_some_and(Vec::is_empty) {
                self.group(title, vec![("Value".into(), text(value))]);
            }
            return;
        };
        let keys = first
            .iter()
            .copied()
            .filter(|k| map.contains_key(*k))
            .chain(
                map.keys()
                    .map(String::as_str)
                    .filter(|k| !first.contains(k)),
            )
            .filter(|k| !omit.contains(k));
        let mut fields = vec![];
        let mut nested = vec![];
        for key in keys {
            let v = &map[key];
            if v.is_null()
                || v.as_str() == Some("")
                || v.as_array().is_some_and(Vec::is_empty)
                || v.as_object().is_some_and(|m| m.is_empty())
            {
                continue;
            }
            if fields.len() + nested.len() >= self.left {
                self.view.more = true;
                break;
            }
            if v.is_object() || v.as_array().is_some_and(|a| a.iter().any(Value::is_object)) {
                nested.push((key, v));
            } else {
                let value = text(v);
                let value = match key {
                    "file" | "source_path" | "network_file" | "process_source" | "descriptor_source"
                    | "executable_source" => crate::paths::readable(&value),
                    _ => value,
                };
                fields.push((label(key), value));
            }
        }
        self.group(title, fields);
        for (key, child) in nested {
            if self.left == 0 {
                self.view.more = true;
                break;
            }
            self.object(&format!("{title} / {}", label(key)), child, &[], &[]);
        }
    }

    fn record(&mut self, obj: &Value, keys: [&str; 3]) {
        let [database, table, row] = keys.map(|k| text(&obj[k]));
        if database.is_empty() && table.is_empty() && row.is_empty() {
            return;
        }
        if self.view.records.len() >= MAX_FIELDS {
            self.view.more = true;
            return;
        }
        self.view.records.push(Record {
            database,
            table,
            row,
        });
    }

    fn correlation(&mut self, rule: &str, data: &Value) {
        self.view.reason = text(&data["description"]);
        let e = &data["evidence"];
        if e.get("hive").is_some() && e.get("key").is_some() {
            if rule == "VH-RVH-001" {
                if let (Some(name), Some(command)) =
                    (e["value_name"].as_str(), e["value_data"].as_str())
                {
                    let path = command.trim().trim_matches('"');
                    if !name.is_empty()
                        && path.to_ascii_lowercase().ends_with(".exe")
                        && !path.contains('"')
                    {
                        let file = path.rsplit(['\\', '/']).next().unwrap_or(path);
                        let stem = file.to_ascii_lowercase();
                        if path.to_ascii_lowercase().contains("\\appdata\\roaming\\")
                            && !name
                                .to_ascii_lowercase()
                                .contains(stem.trim_end_matches(".exe"))
                        {
                            self.view.reason = format!(
                                r"The logon entry “{name}” points to {file} in the user-writable AppData\Roaming folder."
                            );
                        }
                    }
                }
            }
            self.object(
                "Registry entry",
                e,
                &["hive", "key", "value_name", "value_data"],
                &[],
            );
        } else if !e.is_null() {
            self.object(
                "Evidence",
                e,
                &["file_name", "path", "timestamp", "reason"],
                &[],
            );
        }
        if let Some(records) = data["source_records"].as_array() {
            for row in records {
                self.record(row, ["database", "table", "rowid"]);
            }
        }
        if let Some(events) = data["events"].as_array() {
            for (i, event) in events.iter().enumerate() {
                if self.left == 0 {
                    self.view.more = true;
                    break;
                }
                self.object(
                    &format!("Event {}", i + 1),
                    event,
                    &[
                        "timestamp",
                        "artifact",
                        "summary",
                        "process",
                        "path",
                        "event_id",
                    ],
                    &["source_database", "source_table", "source_row_id"],
                );
                self.record(event, ["source_database", "source_table", "source_row_id"]);
            }
        }
        self.object(
            "Match",
            data,
            &[],
            &["description", "source_records", "evidence", "events"],
        );
    }

    fn yara(&mut self, data: &Value) {
        let mut fields = vec![];
        if let Some(pairs) = data["meta"].as_array() {
            for pair in pairs {
                if let Some(key) = pair.get(0).and_then(Value::as_str) {
                    let value = text(&pair[1]);
                    if key == "description" && self.view.reason.is_empty() {
                        self.view.reason = value;
                    } else {
                        fields.push((label(key), value));
                    }
                }
            }
        } else if let Some(meta) = data.get("meta") {
            self.view.reason = text(&meta["description"]);
            self.object("Rule metadata", meta, &[], &["description"]);
        }
        self.group("Rule metadata", fields);
        self.object(
            "File match",
            data,
            &["identifier", "namespace", "tags"],
            &["meta"],
        );
    }
}

pub fn parse(engine: &str, rule: &str, raw: &str) -> Option<Details> {
    if raw.chars().take(MAX_CHARS + 1).count() > MAX_CHARS {
        return None;
    }
    let data: Value = serde_json::from_str(raw).ok()?;
    let mut b = Builder {
        view: Details::default(),
        left: MAX_FIELDS,
    };
    match engine {
        "VampHunt" if data.is_object() => b.correlation(rule, &data),
        "YARA-X" if data.is_object() => b.yara(&data),
        "Hayabusa/Sigma" if data.is_object() => {
            b.object(
                "Windows event",
                &data,
                &["Timestamp", "Computer", "Channel", "EventID", "RecordID"],
                &["RuleID", "RuleTitle", "Level", "Details", "ExtraFieldInfo"],
            );
            for (key, title) in [
                ("Details", "Event details"),
                ("ExtraFieldInfo", "Additional fields"),
            ] {
                if let Some(v) = data.get(key) {
                    b.object(title, v, &[], &[]);
                }
            }
        }
        "Chainsaw" if data["document"].is_object() => {
            b.object(
                "Match",
                &data,
                &["timestamp", "group", "kind"],
                &["name", "level", "document"],
            );
            let doc = &data["document"];
            b.object("Source file", doc, &["path", "kind"], &["data"]);
            b.object(
                "Artifact",
                &doc["data"],
                &[
                    "FullPath",
                    "EntryId",
                    "FileSize",
                    "IsDeleted",
                    "StandardInfoCreated",
                    "StandardInfoLastModified",
                ],
                &[],
            );
        }
        _ => b.object("Matched fields", &data, &[], &[]),
    }
    if b.view.sections.is_empty() && b.view.records.is_empty() && b.view.reason.is_empty() {
        b.object("Matched fields", &data, &[], &[]);
    }
    Some(b.view)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_values_and_references_stay_exact() {
        let raw = r#"{"description":"A Run entry","evidence":{"hive":"NTUSER.DAT","key":"ROOT\\Run","value_name":"Audio","value_data":"C:\\Users\\A B\\AppData\\Roaming\\sample.exe"},"source_records":[{"database":"C:\\case\\run.db","table":"registry_values","rowid":9007199254740993}]}"#;
        let view = parse("VampHunt", "VH-RVH-001", raw).unwrap();
        assert!(view.reason.contains("sample.exe"));
        assert_eq!(view.sections[0].title, "Registry entry");
        assert_eq!(
            view.sections[0].fields[1],
            ("Key path".into(), r"ROOT\Run".into())
        );
        assert_eq!(
            view.sections[0].fields[3].1,
            r"C:\Users\A B\AppData\Roaming\sample.exe"
        );
        assert_eq!(view.records[0].database, r"C:\case\run.db");
        assert_eq!(view.records[0].row, "9007199254740993");
        assert_eq!(
            parse("VampHunt", "Custom", raw).unwrap().reason,
            "A Run entry"
        );
    }

    #[test]
    fn engine_fields_and_correlated_events_are_readable() {
        for (engine, raw, label, expected) in [
            (
                "YARA-X",
                r#"{"identifier":"test","meta":[["severity","high"],["description","Test rule"],["os","windows"]]}"#,
                "OS",
                "windows",
            ),
            (
                "Hayabusa/Sigma",
                r#"{"Details":{"TargetUserName":"alice"},"EventID":4624}"#,
                "Target User Name",
                "alice",
            ),
            (
                "Chainsaw",
                r#"{"document":{"data":{"FullPath":"C:\\sample.txt","IsDeleted":false}}}"#,
                "Is Deleted",
                "false",
            ),
            (
                "VampHunt",
                r#"{"events":[{"event_id":2,"source_row_id":"evtx:3","summary":"Logon"}]}"#,
                "Summary",
                "Logon",
            ),
            (
                "Other",
                r#"{"nested":[{"field":"value"}]}"#,
                "Field",
                "value",
            ),
        ] {
            let view = parse(engine, "test", raw).unwrap();
            assert!(
                view.sections
                    .iter()
                    .flat_map(|s| &s.fields)
                    .any(|(k, v)| k == label && v == expected),
                "{engine}: {view:?}"
            );
            if engine == "VampHunt" {
                assert_eq!(view.records[0].row, "evtx:3");
            }
        }
    }

    #[test]
    fn raw_fallback_and_limits() {
        for invalid in ["", "ordinary text", "{\"open\":"] {
            assert!(parse("test", "", invalid).is_none());
        }
        let large = serde_json::json!({"field":"x".repeat(MAX_CHARS)}).to_string();
        assert!(parse("test", "", &large).is_none());
        let many =
            serde_json::json!({"events":vec![serde_json::json!({"artifact":"evtx"});MAX_FIELDS+1]});
        let view = parse("VampHunt", "", &many.to_string()).unwrap();
        assert!(view.more);
        assert_eq!(view.sections.len(), MAX_FIELDS);
    }
}

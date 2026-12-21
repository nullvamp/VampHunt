use chrono::{DateTime, NaiveDateTime, Utc};
use regex::Regex;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs,
    io::{BufWriter, Write},
    path::Path,
    sync::LazyLock,
};

#[cfg(target_os = "windows")]
use std::{os::windows::process::CommandExt, process::Command};

const REPORT_LOGO_BASE64: &str = "PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSIxNjAiIGhlaWdodD0iMTYwIiB2aWV3Qm94PSIwIDAgNDAgNDAiPgogIDxnIGZpbGw9Im5vbmUiIHN0cm9rZT0iIzhCODRGNyIgc3Ryb2tlLXdpZHRoPSI1LjUiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIgc3Ryb2tlLWxpbmVqb2luPSJyb3VuZCI+CiAgICA8cGF0aCBkPSJNMjQgNiBMMTAuNSAxOS41IEwxMi40IDIxLjQiLz4KICAgIDxwYXRoIGQ9Ik0xNy4yIDMxLjIgTDI4LjIgMjAuMiIvPgogIDwvZz4KICA8cmVjdCB4PSIxOC4yIiB5PSIxNy45IiB3aWR0aD0iMy44IiBoZWlnaHQ9IjMuOCIgcng9IjAuNSIgZmlsbD0iIzhCODRGNyIvPgo8L3N2Zz4K";

const REPORT_CSS: &str = include_str!("report.css");

#[derive(Deserialize)]
struct CaseRecord {
    id: String,
    name: String,
    examiner: String,
    #[serde(default)]
    created_utc: Option<String>,
}

#[derive(Serialize)]
pub struct GeneratedReport {
    name: String,
    path: String,
    kind: String,
    bytes: u64,
    modified_utc: String,
}
fn esc(v: &str) -> String {
    v.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

// Preserve the original fraction, including trailing zeros. Only the whole
// seconds need a timezone conversion. Never change the database or CSV.
static TIMESTAMP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b([0-9]{4}-[0-9]{2}-[0-9]{2})[T ]([0-9]{2}:[0-9]{2}:[0-9]{2})(\.[0-9]+)?(?: ?(Z|UTC|[+-][0-9]{2}:?[0-9]{2}))?\b").unwrap()
});

fn time_markup(parts: &regex::Captures<'_>) -> Option<String> {
    let local = format!("{} {}", &parts[1], &parts[2]);
    let zone = parts.get(4).map_or("Z", |m| m.as_str());
    let utc = if zone.starts_with(['+', '-']) {
        DateTime::parse_from_str(&format!("{local}{zone}"), "%Y-%m-%d %H:%M:%S%z")
            .ok()?
            .naive_utc()
    } else {
        NaiveDateTime::parse_from_str(&local, "%Y-%m-%d %H:%M:%S").ok()?
    };
    let seconds = utc.format("%Y-%m-%d %H:%M:%S");
    let fraction = parts.get(3).map_or("", |m| m.as_str());
    Some(format!(
        r#"<time title="{seconds}{fraction} UTC">{seconds} UTC</time>"#
    ))
}

fn report_time(value: &str) -> String {
    TIMESTAMP
        .captures(value)
        .filter(|parts| &parts[0] == value)
        .and_then(|parts| time_markup(&parts))
        .unwrap_or_else(|| esc(value))
}

fn timed_text(value: &str) -> String {
    // In surrounding text only convert timestamps with an explicit zone.
    let mut html = String::new();
    let mut start = 0;
    for parts in TIMESTAMP.captures_iter(value) {
        if parts.get(4).is_none() {
            continue;
        }
        if let Some(time) = time_markup(&parts) {
            let matched = parts.get(0).unwrap();
            html.push_str(&esc(&value[start..matched.start()]));
            html.push_str(&time);
            start = matched.end();
        }
    }
    html.push_str(&esc(&value[start..]));
    html
}

fn severity_class(value: &str) -> &'static str {
    match value.trim().to_ascii_lowercase().as_str() {
        "critical" => "critical",
        "high" => "high",
        "medium" => "medium",
        "low" => "low",
        _ => "unknown",
    }
}

fn count_severity(counts: &mut [usize; 5], value: &str) {
    let index = match severity_class(value) {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    };
    counts[index] += 1;
}

fn format_count(value: i64) -> String {
    let digits = value.to_string();
    let mut result = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            result.push(',');
        }
        result.push(c);
    }
    result
}

fn match_fields(parsed: Option<&crate::match_details::Details>, target: &str) -> String {
    let mut html = String::new();
    // A registry target can repeat the entire record. Keep the exact combined
    // string accessible without preceding the individual fields with it.
    let registry = parsed.is_some_and(|v| v.sections.iter().any(|s| s.title == "Registry entry"));
    if !registry {
        html.push_str(&format!(
            r#"<div class="target"><span>Target</span><code>{}</code></div>"#,
            timed_text(target)
        ));
    }
    if let Some(view) = parsed {
        if !view.reason.is_empty() {
            html.push_str(&format!(
                r#"<p class="reason"><strong>Why it matched</strong> {}</p>"#,
                timed_text(&view.reason)
            ));
        }
        for section in &view.sections {
            html.push_str(&format!(
                "<h4>{}</h4><dl class=\"fields\">",
                esc(&section.title)
            ));
            for (label, value) in &section.fields {
                let content = match value.rsplit_once('\\') {
                    Some((dir, file))
                        if label == "Value data" && file.to_lowercase().ends_with(".exe") =>
                    {
                        format!("{}\\<mark>{}</mark>", esc(dir), esc(file))
                    }
                    _ => timed_text(value),
                };
                html.push_str(&format!(
                    "<div><dt>{}</dt><dd><code>{}</code></dd></div>",
                    esc(label),
                    content
                ));
            }
            html.push_str("</dl>");
        }
        if !view.records.is_empty() {
            html.push_str(if view.records.len() == 1 {
                "<h4>Source record</h4>"
            } else {
                "<h4>Source records</h4>"
            });
            for record in &view.records {
                html.push_str(r#"<dl class="record">"#);
                for (label, value) in [
                    ("Database", &record.database),
                    ("Table", &record.table),
                    ("Row ID", &record.row),
                ] {
                    if !value.is_empty() {
                        html.push_str(&format!(
                            "<div><dt>{label}</dt><dd><code>{}</code></dd></div>",
                            esc(value)
                        ));
                    }
                }
                html.push_str("</dl>");
            }
        }
        if view.more {
            html.push_str("<p>Additional fields are available in the raw source.</p>");
        }
    }
    if registry {
        html.push_str(&format!(
            r#"<details class="raw"><summary>Full target</summary><pre>{}</pre></details>"#,
            timed_text(target)
        ));
    }
    html
}

fn raw_source(raw: &str, parsed: bool) -> String {
    let mut html = String::new();
    if !raw.is_empty() {
        let label = if parsed { "Raw JSON" } else { "Saved source" };
        let open = if !parsed { " open" } else { "" };
        html.push_str(&format!(
            r#"<details class="raw output"{open}><summary>{label}</summary><pre>{}</pre></details>"#,
            esc(raw)
        ));
    } else {
        html.push_str(r#"<p class="muted">No source text was saved for this match.</p>"#);
    }
    html
}

fn has_table(db: &Connection, name: &str) -> Result<bool, String> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
        [name],
        |r| r.get(0),
    )
    .map_err(|e| e.to_string())
}

// Keep raw values out of the sorting pass and write one match at a time.
// This also keeps excluded records out of both the search index and the HTML.
fn write_matches(out: &mut impl Write, db: &Connection, ids: &[i64]) -> Result<(), String> {
    if ids.is_empty() {
        return Ok(());
    }
    let has_raw: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('detection_leads') WHERE name='raw')",
            [],
            |r| r.get(0),
        )
        .map_err(|e| e.to_string())?;
    let source = if has_raw { "coalesce(raw,'')" } else { "''" };
    let sql = format!(
        "SELECT engine, rule_id, title, severity, target, source, created_utc, {source}
                       FROM detection_leads WHERE id=?1"
    );
    let mut statement = db.prepare(&sql).map_err(|e| e.to_string())?;
    let mut links = if has_table(db, "detection_lead_events")? {
        Some(
            db.prepare(
                "SELECT e.timestamp_utc, e.summary,e.source_database,e.source_table,cast(e.source_row_id as text)
            FROM detection_lead_events l JOIN events e ON e.id=l.event_id
            WHERE l.lead_id=?1 ORDER BY e.timestamp_utc,e.id",
            )
            .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };
    for (index, id) in ids.iter().enumerate() {
        let [engine, stored_id, title, severity, target, source, created, raw]: [String; 8] =
            statement
                .query_row([id], |r| {
                    Ok([
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ])
                })
                .map_err(|e| e.to_string())?;
        let rule = crate::detections::folders::display_id(&stored_id);
        let parsed = crate::match_details::parse(&engine, &stored_id, &raw);
        let class = severity_class(&severity);
        let number = index + 1;
        let open = if index == 0 { " open" } else { "" };
        write!(
            out,
            include_str!("report_match.html"),
            id = id,
            class = class,
            open = open,
            number = number,
            severity = esc(&severity),
            title = esc(&title),
            engine = esc(&engine),
            rule = esc(rule),
            source = esc(&source),
            created = report_time(&created),
            fields = match_fields(parsed.as_ref(), &target)
        )
        .map_err(|e| e.to_string())?;
        if let Some(links) = &mut links {
            let mut rows = links.query([id]).map_err(|e| e.to_string())?;
            let mut first = true;
            while let Some(row) = rows.next().map_err(|e| e.to_string())? {
                if first {
                    write!(out, "<h4>Linked events</h4><ol class=\"links\">")
                        .map_err(|e| e.to_string())?;
                    first = false;
                }
                let column = |i: usize| {
                    row.get::<_, Option<String>>(i)
                        .map(|v| v.unwrap_or_default())
                        .map_err(|e| e.to_string())
                };
                write!(
                    out,
                    r#"<li><span>{}</span><strong>{}</strong><code>{} · {} · row {}</code></li>"#,
                    report_time(&column(0)?),
                    timed_text(&column(1)?),
                    esc(&crate::paths::readable(&column(2)?)),
                    esc(&column(3)?),
                    esc(&column(4)?)
                )
                .map_err(|e| e.to_string())?;
            }
            if !first {
                write!(out, "</ol>").map_err(|e| e.to_string())?;
            }
        }
        writeln!(
            out,
            "{}</div></details>",
            raw_source(&raw, parsed.is_some())
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn event_context(host: &str, user: &str, process: &str, path: &str) -> String {
    let mut values = String::new();
    for (label, value) in [
        ("Host", host),
        ("User", user),
        ("Process", process),
        ("Path", path),
    ] {
        if !value.trim().is_empty() {
            values.push_str(&format!(
                "<div class=\"context-item\"><b>{}</b><span>{}</span></div>",
                label,
                esc(value.trim())
            ));
        }
    }
    if values.is_empty() {
        "<span class=\"subtext\">No host, user, process, or path recorded</span>".into()
    } else {
        format!("<div class=\"context-list\">{values}</div>")
    }
}

fn csv_field(value: &str) -> String {
    let protected = if value.starts_with(['=', '+', '-', '@']) {
        format!("'{value}")
    } else {
        value.to_owned()
    };
    format!("\"{}\"", protected.replace('"', "\"\""))
}

fn case_root_and_reports(
    case_path: &str,
) -> Result<(std::path::PathBuf, std::path::PathBuf), String> {
    let root = Path::new(case_path)
        .canonicalize()
        .map_err(|_| "Open a valid case first.".to_string())?;
    if !root.join("case.json").is_file() {
        return Err("This folder is not a VampHunt case.".into());
    }
    let reports = root
        .join("REPORTS")
        .canonicalize()
        .map_err(|_| "The case reports directory is unavailable.".to_string())?;
    if !reports.starts_with(&root) {
        return Err("The case reports directory points outside this case.".into());
    }
    Ok((root, reports))
}

fn case_database_and_reports(case_path: &str) -> Result<(Connection, std::path::PathBuf), String> {
    let (root, reports) = case_root_and_reports(case_path)?;
    let database_dir = root
        .join("DATABASE")
        .canonicalize()
        .map_err(|_| "The case database directory is unavailable.".to_string())?;
    if !database_dir.starts_with(&root) {
        return Err("The case database directory points outside this case.".into());
    }
    let database = crate::paths::case_database(&root)?
        .canonicalize()
        .map_err(|_| "No normalized evidence exists in this case yet.".to_string())?;
    if !database.starts_with(&database_dir) {
        return Err("The case database points outside this case.".into());
    }
    let db = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| error.to_string())?;
    Ok((db, reports))
}

fn validated_report_output(
    case_path: &str,
    report_path: &str,
) -> Result<std::path::PathBuf, String> {
    let (_, reports) = case_root_and_reports(case_path)?;
    let requested = Path::new(report_path.trim());
    let metadata = fs::symlink_metadata(requested)
        .map_err(|_| "The generated report no longer exists.".to_string())?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err("The selected item is not a regular report file.".into());
    }
    let output = requested
        .canonicalize()
        .map_err(|error| format!("Could not verify the report path: {error}"))?;
    if output.parent() != Some(reports.as_path()) {
        return Err("The selected file is outside this case's REPORTS folder.".into());
    }
    let extension = output
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or_default();
    if !extension.eq_ignore_ascii_case("html") && !extension.eq_ignore_ascii_case("csv") {
        return Err(
            "Only generated HTML reports and timeline CSV files can be managed here.".into(),
        );
    }
    Ok(output)
}

pub fn list_generated_reports(case_path: String) -> Result<Vec<GeneratedReport>, String> {
    let (_, reports) = case_root_and_reports(&case_path)?;
    let mut outputs = Vec::new();
    for entry in fs::read_dir(&reports)
        .map_err(|error| format!("Could not read the case reports directory: {error}"))?
    {
        let entry = entry.map_err(|error| format!("Could not read a report entry: {error}"))?;
        let metadata = entry
            .file_type()
            .map_err(|error| format!("Could not inspect a report entry: {error}"))?;
        if !metadata.is_file() || metadata.is_symlink() {
            continue;
        }
        let path = entry.path();
        let extension = path
            .extension()
            .and_then(|value| value.to_str())
            .unwrap_or_default();
        let kind = if extension.eq_ignore_ascii_case("html") {
            "HTML report"
        } else if extension.eq_ignore_ascii_case("csv") {
            "Timeline CSV"
        } else {
            continue;
        };
        let metadata = entry
            .metadata()
            .map_err(|error| format!("Could not read report metadata: {error}"))?;
        let modified_utc = metadata
            .modified()
            .map(DateTime::<Utc>::from)
            .map(|value| value.to_rfc3339())
            .unwrap_or_else(|_| "Unknown".into());
        outputs.push(GeneratedReport {
            name: entry.file_name().to_string_lossy().into_owned(),
            path: crate::paths::display(&path),
            kind: kind.into(),
            bytes: metadata.len(),
            modified_utc,
        });
    }
    outputs.sort_by(|left, right| {
        right
            .modified_utc
            .cmp(&left.modified_utc)
            .then_with(|| left.name.cmp(&right.name))
    });
    Ok(outputs)
}

#[cfg(target_os = "windows")]
pub(crate) fn open_with_explorer(path: &Path, reveal: bool) -> Result<(), String> {
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let mut command = Command::new("explorer.exe");
    if reveal {
        command.arg(format!("/select,{}", path.display()));
    } else {
        command.arg(path);
    }
    command
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|error| format!("Could not open Windows Explorer: {error}"))?;
    Ok(())
}

#[cfg(not(target_os = "windows"))]
pub(crate) fn open_with_explorer(_path: &Path, _reveal: bool) -> Result<(), String> {
    Err("Opening generated reports is currently supported on Windows.".into())
}

#[tauri::command]
pub fn open_generated_report(case_path: String, report_path: String) -> Result<(), String> {
    let report = validated_report_output(&case_path, &report_path)?;
    open_with_explorer(&report, false)
}

#[tauri::command]
pub fn reveal_generated_report(case_path: String, report_path: String) -> Result<(), String> {
    let report = validated_report_output(&case_path, &report_path)?;
    open_with_explorer(&report, true)
}

#[tauri::command]
pub fn delete_generated_report(case_path: String, report_path: String) -> Result<String, String> {
    let report = validated_report_output(&case_path, &report_path)?;
    fs::remove_file(&report).map_err(|error| format!("Could not delete the report: {error}"))?;
    Ok(crate::paths::display(&report))
}

pub fn export_timeline_csv(case_path: String) -> Result<String, String> {
    let (db, reports) = case_database_and_reports(&case_path)?;
    let output = reports.join(format!(
        "timeline-{}.csv",
        Utc::now().format("%Y%m%d-%H%M%S")
    ));
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&output)
        .map_err(|error| format!("Could not create the timeline export: {error}"))?;
    let mut writer = BufWriter::new(file);
    writer
        .write_all(b"\xef\xbb\xbftimestamp_utc,artifact_type,event_type,host,user,path,process,summary,parser,source_database,source_table,source_row_id\r\n")
        .map_err(|error| error.to_string())?;
    let mut statement = db
        .prepare("SELECT coalesce(timestamp_utc,''),artifact_type,event_type,coalesce(host,''),coalesce(user,''),coalesce(path,''),coalesce(process,''),summary,parser,source_database,source_table,source_row_id FROM events ORDER BY timestamp_utc IS NULL,timestamp_utc,id")
        .map_err(|error| error.to_string())?;
    let mut rows = statement.query([]).map_err(|error| error.to_string())?;
    while let Some(row) = rows.next().map_err(|error| error.to_string())? {
        let fields = (0..12)
            .map(|index| {
                row.get::<_, String>(index).map(|value| {
                    let value = if index == 9 {
                        crate::paths::readable(&value)
                    } else {
                        value
                    };
                    csv_field(&value)
                })
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        writer
            .write_all(format!("{}\r\n", fields.join(",")).as_bytes())
            .map_err(|error| error.to_string())?;
    }
    writer.flush().map_err(|error| error.to_string())?;
    Ok(crate::paths::display(&output))
}

pub fn generate_html_report(
    case_path: String,
    excluded_finding_ids: Vec<i64>,
    excluded_lead_ids: Vec<i64>,
    selected_lead_levels: Option<Vec<String>>,
) -> Result<String, String> {
    let (db, reports) = case_database_and_reports(&case_path)?;
    let case: CaseRecord = serde_json::from_slice(
        &fs::read(Path::new(&case_path).join("case.json")).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    write_report(
        db,
        &reports,
        case,
        excluded_finding_ids,
        excluded_lead_ids,
        selected_lead_levels,
    )
}

fn write_report(
    mut db: Connection,
    reports: &Path,
    case: CaseRecord,
    excluded_finding_ids: Vec<i64>,
    excluded_lead_ids: Vec<i64>,
    selected_lead_levels: Option<Vec<String>>,
) -> Result<String, String> {
    let db = db.transaction().map_err(|e| e.to_string())?;
    let events: i64 = db
        .query_row("SELECT count(*) FROM events", [], |r| r.get(0))
        .map_err(|e| e.to_string())?;
    let entities: i64 = db
        .query_row("SELECT count(*) FROM entities", [], |r| r.get(0))
        .map_err(|e| e.to_string())?;
    let excluded_finding_ids = excluded_finding_ids.into_iter().collect::<HashSet<_>>();
    let excluded_lead_ids = excluded_lead_ids.into_iter().collect::<HashSet<_>>();
    let mut finding_body = String::new();
    let mut finding_count = 0_usize;
    let mut finding_severities = [0_usize; 5];
    let mut excluded_finding_count = 0_usize;
    if has_table(&db, "findings")? {
        let mut findings=db.prepare("SELECT id,title,severity,status,notes FROM findings ORDER BY CASE severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 ELSE 1 END DESC").map_err(|e|e.to_string())?;
        let rows = findings
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        for row in rows {
            let (id, title, severity, status, notes) = row.map_err(|e| e.to_string())?;
            if excluded_finding_ids.contains(&id) {
                excluded_finding_count += 1;
                continue;
            }
            finding_count += 1;
            count_severity(&mut finding_severities, &severity);
            let mut evidence=db.prepare("SELECT e.timestamp_utc,e.summary,coalesce(e.host,''),coalesce(e.user,''),coalesce(e.process,''),coalesce(e.path,''),e.source_database,e.source_table,e.source_row_id FROM events e JOIN finding_events fe ON fe.event_id=e.id WHERE fe.finding_id=?1 ORDER BY e.timestamp_utc").map_err(|e|e.to_string())?;
            let items = evidence
                .query_map([id], |r| {
                    Ok((
                        r.get::<_, Option<String>>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, String>(8)?,
                    ))
                })
                .map_err(|e| e.to_string())?;
            let mut evidence_body = String::new();
            let mut evidence_count = 0_usize;
            for item in items {
                let (time, summary, host, user, process, path, database, table, row) =
                    item.map_err(|e| e.to_string())?;
                evidence_count += 1;
                evidence_body.push_str(&format!(
                    "<tr><td>{}</td><td><strong>{}</strong></td><td>{}</td><td><div class=\"source-ref\"><code>{}</code><span>{} · row {}</span></div></td></tr>",
                    report_time(time.as_deref().unwrap_or("No timestamp")),
                    timed_text(&summary),
                    event_context(&host, &user, &process, &path),
                    esc(&crate::paths::readable(&database)),
                    esc(&table),
                    esc(&row)
                ));
            }
            if evidence_body.is_empty() {
                evidence_body.push_str("<tr><td colspan=\"4\" class=\"empty-state\">No supporting records are linked to this finding.</td></tr>");
            }
            let notes = if notes.trim().is_empty() {
                "No analyst notes recorded.".to_string()
            } else {
                esc(notes.trim())
            };
            let severity_style = severity_class(&severity);
            finding_body.push_str(&format!(
                "<article class=\"finding-card severity-{severity_style}\" id=\"finding-{id}\"><div class=\"finding-header\"><div><div class=\"finding-identity\"><span class=\"severity-pill {severity_style}\">{}</span><span class=\"record-id\">Finding {id}</span></div><h3>{}</h3></div><span class=\"status-pill\">{}</span></div><div class=\"finding-notes\"><strong>Analyst notes</strong><p>{notes}</p></div><div class=\"evidence-title\">Supporting records · {evidence_count}</div><div class=\"table-wrap\"><table><thead><tr><th>Time (UTC)</th><th>Event</th><th>Context</th><th>Source record</th></tr></thead><tbody>{evidence_body}</tbody></table></div></article>",
                esc(&severity),
                esc(&title),
                esc(&status),
            ));
        }
    }
    let mut ids = Vec::new();
    let mut excluded_lead_count = 0_usize;
    let mut lead_severities = [0_usize; 5];
    if has_table(&db, "detection_leads")? {
        let mut leads=db.prepare("SELECT id,severity FROM detection_leads ORDER BY CASE severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 1 ELSE 0 END DESC,created_utc DESC,id DESC").map_err(|e|e.to_string())?;
        let rows = leads
            .query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| e.to_string())?;
        for row in rows {
            let (id, severity) = row.map_err(|e| e.to_string())?;
            if excluded_lead_ids.contains(&id)
                || selected_lead_levels
                    .as_ref()
                    .is_some_and(|levels| !levels.contains(&severity))
            {
                excluded_lead_count += 1;
            } else {
                ids.push(id);
                count_severity(&mut lead_severities, &severity);
            }
        }
    }
    let lead_count = ids.len();
    if finding_count == 0 && lead_count == 0 {
        return Err("Everything is excluded. Include at least one finding or rule match.".into());
    }

    let generated = Utc::now();
    let generated_utc = report_time(&generated.to_rfc3339());
    let mut counts = String::new();
    let mut options = String::new();
    for (index, level) in ["Critical", "High", "Medium", "Low", "Unknown"]
        .iter()
        .enumerate()
    {
        let n = lead_severities[index];
        let class = severity_class(level);
        let included = finding_severities[index] + n;
        if included != 0 {
            counts.push_str(&format!(
                r#"<li class="{class}">{level}<b>{included}</b></li>"#
            ));
        }
        if n != 0 {
            options.push_str(&format!(
                r#"<option value="{class}">{level} ({n})</option>"#
            ));
        }
    }
    let mut file = tempfile::NamedTempFile::new_in(reports).map_err(|e| e.to_string())?;
    {
        let mut out = BufWriter::new(file.as_file_mut());
        use base64::{engine::general_purpose::STANDARD, Engine};
        use sha2::{Digest, Sha256};
        let script = include_str!("report.js").replace("\r\n", "\n");
        let script_hash = STANDARD.encode(Sha256::digest(script.as_bytes()));
        let case_id = esc(&case.id);
        write!(
            out,
            include_str!("report_header.html"),
            title = esc(&case.name),
            case_id = case_id,
            examiner = esc(&case.examiner),
            generated = generated_utc,
            created = report_time(case.created_utc.as_deref().unwrap_or("Not recorded")),
            logo = REPORT_LOGO_BASE64,
            css = REPORT_CSS,
            script_hash = script_hash,
            finding_count = finding_count,
            lead_count = lead_count,
            counts = counts,
            events = format_count(events),
            entities = format_count(entities),
            excluded_findings = excluded_finding_count,
            excluded_leads = excluded_lead_count,
        )
        .map_err(|e| e.to_string())?;
        if finding_count == 0 {
            write!(
                out,
                r#"<p class="empty-state">No analyst findings included.</p>"#
            )
            .map_err(|e| e.to_string())?;
        } else {
            out.write_all(finding_body.as_bytes())
                .map_err(|e| e.to_string())?;
        }
        write!(out,r#"</section><section id="rule-matches"><h2>Rule matches <span>{lead_count}</span></h2>"#).map_err(|e|e.to_string())?;
        if lead_count == 0 {
            write!(
                out,
                r#"<p class="empty-state">No rule matches included.</p>"#
            )
            .map_err(|e| e.to_string())?;
        } else {
            write!(out, include_str!("report_toolbar.html"), options = options)
                .map_err(|e| e.to_string())?;
            write_matches(&mut out, &db, &ids)?;
        }
        write!(
            out,
            include_str!("report_footer.html"),
            case_id = case_id,
            generated = generated_utc,
            script = script
        )
        .map_err(|e| e.to_string())?;
        out.flush().map_err(|e| e.to_string())?;
    }
    // Preserve earlier reports even if two exports finish in the same second.
    let stamp = generated.format("%Y%m%d-%H%M%S");
    let mut suffix = String::new();
    for n in 1..=1000 {
        let output = reports.join(format!("investigation-report-{stamp}{suffix}.html"));
        match file.persist_noclobber(&output) {
            Ok(_) => return Ok(crate::paths::display(&output)),
            Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
                file = error.file;
                suffix = format!("-{n}");
            }
            Err(error) => return Err(error.error.to_string()),
        }
    }
    Err("Could not reserve a unique report filename.".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn timestamps_show_seconds_with_exact_fractions_on_hover() {
        for (input, expected) in [
            (
                "2026-10-06T09:52:41.146022+00:00",
                "2026-10-06 09:52:41.146022 UTC",
            ),
            (
                "2026-10-06 09:52:41.120000 UTC",
                "2026-10-06 09:52:41.120000 UTC",
            ),
            (
                "2026-10-06T09:52:41.999999999Z",
                "2026-10-06 09:52:41.999999999 UTC",
            ),
            (
                "2026-10-07T00:22:41.1234567+03:30",
                "2026-10-06 20:52:41.1234567 UTC",
            ),
            ("2026-10-05 23:15:10 -0200", "2026-10-06 01:15:10 UTC"),
            ("2026-10-06 09:52:41", "2026-10-06 09:52:41 UTC"),
        ] {
            assert_eq!(
                report_time(input),
                format!(r#"<time title="{expected}">{} UTC</time>"#, &expected[..19])
            );
        }
        for value in [
            "No timestamp",
            "2026-01-01",
            "2026-02-30T12:00:00Z",
            "<script>",
        ] {
            assert_eq!(report_time(value), esc(value));
        }
        let text = timed_text("<a> 2026-10-06T09:52:41.12Z & 2026-10-06 09:55:00.123456 UTC");
        assert!(text.starts_with("&lt;a&gt; <time"));
        assert!(text.contains(" UTC</time> &amp; <time"));
        assert_eq!(text.matches("<time ").count(), 2);
    }
    #[test]
    fn escapes_report_values() {
        assert_eq!(esc("<script>&"), "&lt;script&gt;&amp;");
        assert_eq!(esc("O'Brien"), "O&#39;Brien");
        assert_eq!(csv_field("hello, \"world\""), "\"hello, \"\"world\"\"\"");
        assert_eq!(csv_field("=cmd|' /C calc'!A0"), "\"'=cmd|' /C calc'!A0\"");
    }
    #[test]
    #[ignore = "requires VAMPHUNT_TEST_CASE and an empty VAMPHUNT_REPORT_PREVIEW directory"]
    fn preview_saved_matches() {
        let path = std::env::var("VAMPHUNT_TEST_CASE").unwrap();
        let directory = std::path::PathBuf::from(std::env::var("VAMPHUNT_REPORT_PREVIEW").unwrap());
        assert!(fs::read_dir(&directory).unwrap().next().is_none());
        let (db, _) = case_database_and_reports(&path).unwrap();
        let case =
            serde_json::from_slice(&fs::read(Path::new(&path).join("case.json")).unwrap()).unwrap();
        let count: i64 = db
            .query_row("SELECT count(*) FROM detection_leads", [], |r| r.get(0))
            .unwrap();
        let output = write_report(db, &directory, case, vec![], vec![], None).unwrap();
        let html = fs::read_to_string(&output).unwrap();
        assert_eq!(
            html.matches("<details class=\"match\"").count(),
            count as usize
        );
        println!("Rendered {count} matches into {output}");
    }

    #[test]
    fn exported_sources_are_inert_and_unrated_matches_stay_unrated() {
        let raw = r#"{"evidence":{"value_data":"</pre><script>bad()</script>","hive":"H","key":"A&B"},"source_records":[{"database":"<db>","table":"<table>","rowid":"<row>"}]}"#;
        let parsed = crate::match_details::parse("VampHunt", "test", raw).unwrap();
        let html = match_fields(Some(&parsed), "<target>") + &raw_source(raw, true);
        for escaped in [
            "&lt;script&gt;",
            "A&amp;B",
            "&lt;db&gt;",
            "&lt;table&gt;",
            "&lt;row&gt;",
            "&lt;target&gt;",
        ] {
            assert!(html.contains(escaped));
        }
        assert!(!html.contains("<script>"));
        assert_eq!(severity_class("Unknown"), "unknown");
        assert!(raw_source("<broken>", false).contains("&lt;broken&gt;"));
    }

    #[test]
    fn builds_an_evidence_backed_report() {
        let root = std::env::temp_dir().join(format!("vamphunt-report-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("DATABASE")).unwrap();
        fs::create_dir(root.join("REPORTS")).unwrap();
        fs::write(
            root.join("case.json"),
            r#"{"id":"CASE-1","name":"Test Investigation","examiner":"Analyst","created_utc":"2026-10-06T09:52:41.146022+00:00"}"#,
        )
        .unwrap();
        let db = Connection::open(root.join("DATABASE/vamphunt.db")).unwrap();
        db.execute_batch("CREATE TABLE events(id INTEGER PRIMARY KEY,timestamp_utc TEXT,artifact_type TEXT,event_type TEXT,host TEXT,user TEXT,path TEXT,process TEXT,summary TEXT,parser TEXT,source_database TEXT,source_table TEXT,source_row_id TEXT);CREATE TABLE entities(id INTEGER);CREATE TABLE findings(id INTEGER PRIMARY KEY,title TEXT,severity TEXT,status TEXT,notes TEXT);CREATE TABLE finding_events(finding_id INTEGER,event_id INTEGER);CREATE TABLE detection_leads(id INTEGER PRIMARY KEY,engine TEXT,rule_id TEXT,title TEXT,severity TEXT,target TEXT,source TEXT,created_utc TEXT,raw TEXT);CREATE TABLE detection_lead_events(lead_id INTEGER,event_id INTEGER);INSERT INTO events VALUES(1,'2026-09-02T10:00:00Z','evtx','windows_event','WS-42','alice',NULL,NULL,'=Remote logon','evtx','evtx.db','evtx_events','Security.evtx:42');INSERT INTO entities VALUES(1);INSERT INTO findings VALUES(1,'Possible lateral movement','High','Confirmed','Reviewed by analyst');INSERT INTO finding_events VALUES(1,1);INSERT INTO detection_leads VALUES(7,'Hayabusa/Sigma','RULE-7','Remote execution','High','WS-42 | Security event 4624','SigmaHQ','2026-09-02T10:05:00Z','{}');INSERT INTO detection_lead_events VALUES(7,1);").unwrap();
        db.execute_batch("UPDATE events SET timestamp_utc='2026-09-02T13:00:00.123400+03:00';
            UPDATE detection_leads SET target='WS-42 | Security event 4624 | 2026-09-02T10:05:00.9876543Z';").unwrap();
        db.execute(
            "UPDATE detection_leads SET raw=?1",
            [r#"{"Details":{"TargetUserName":"hidden_for_low"},"RecordID":119}"#],
        )
        .unwrap();
        drop(db);
        let report =
            generate_html_report(root.display().to_string(), vec![], vec![], None).unwrap();
        let html = fs::read_to_string(&report).unwrap();
        assert!(html
            .contains(r#"title="2026-10-06 09:52:41.146022 UTC">2026-10-06 09:52:41 UTC</time>"#));
        assert!(html
            .contains(r#"title="2026-09-02 10:00:00.123400 UTC">2026-09-02 10:00:00 UTC</time>"#));
        assert!(html
            .contains(r#"title="2026-09-02 10:05:00.9876543 UTC">2026-09-02 10:05:00 UTC</time>"#));
        assert!(html.contains(r#"title="2026-09-02 10:05:00 UTC">2026-09-02 10:05:00 UTC</time>"#));
        assert_eq!(html.matches("<time title=").count(), 7);
        assert!(!html.contains("+00:00"));
        assert!(html.contains("Possible lateral movement"));
        assert!(html.contains("Security.evtx:42"));
        assert!(html.contains("Test Investigation"));
        assert!(html.contains("Remote execution"));
        assert!(html.contains("RULE-7"));
        assert!(html.contains("data:image/svg+xml;base64,"));
        assert!(html.contains(REPORT_LOGO_BASE64));
        assert!(html.contains("--accent: #8b84f7"));
        assert!(html.contains("id=\"case-summary\""));
        assert!(html.contains("id=\"analyst-findings\""));
        assert!(html.contains("id=\"rule-matches\""));
        assert!(html.contains("How to verify a record"));
        assert!(html.contains("hidden_for_low"));
        assert!(html.contains("Target User Name"));
        assert!(html.contains("Raw JSON"));
        assert!(html.contains("Linked events"));
        let csv = export_timeline_csv(root.display().to_string()).unwrap();
        let csv_contents = fs::read_to_string(&csv).unwrap();
        assert!(csv_contents.contains("2026-09-02T13:00:00.123400+03:00"));
        assert!(csv_contents.contains("\"'=Remote logon\""));
        assert!(csv_contents.contains("\"Security.evtx:42\""));

        let generated = list_generated_reports(root.display().to_string()).unwrap();
        assert_eq!(generated.len(), 2);
        assert!(generated
            .iter()
            .any(|item| item.path == report && item.kind == "HTML report"));
        assert!(generated
            .iter()
            .any(|item| item.path == csv && item.kind == "Timeline CSV"));

        let outside = root.join("outside.html");
        fs::write(&outside, "not a managed report").unwrap();
        let error =
            delete_generated_report(root.display().to_string(), outside.display().to_string())
                .unwrap_err();
        assert!(error.contains("outside this case's REPORTS folder"));
        delete_generated_report(root.display().to_string(), csv.clone()).unwrap();
        assert!(!Path::new(&csv).exists());
        let filtered = generate_html_report(
            root.display().to_string(),
            vec![],
            vec![],
            Some(vec!["Low".into()]),
        )
        .unwrap();
        let html = fs::read_to_string(&filtered).unwrap();
        assert!(html.contains("Possible lateral movement"));
        assert!(!html.contains("RULE-7"));
        assert!(!html.contains("hidden_for_low"));
        assert_ne!(filtered, report);
        assert!(fs::read_to_string(&report)
            .unwrap()
            .contains("hidden_for_low"));
        let only_leads = generate_html_report(
            root.display().to_string(),
            vec![1],
            vec![],
            Some(vec!["High".into()]),
        )
        .unwrap();
        let html = fs::read_to_string(only_leads).unwrap();
        assert!(html.contains("RULE-7"));
        assert!(!html.contains("Possible lateral movement"));
        assert!(
            generate_html_report(root.display().to_string(), vec![1], vec![], Some(vec![]))
                .is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }
}

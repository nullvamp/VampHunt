use super::*;
use cap_std::fs::{Dir, OpenOptions};
use sha2::{Digest, Sha256};

fn area(case: &str, folder: &str, source: &str) -> Result<Dir> {
    let case = crate::cases::open_case(case.into())?;
    let base = Path::new(&case.path).canonicalize()?;
    let root = Dir::open_ambient_dir(&base, cap_std::ambient_authority())?;
    let metadata = root.symlink_metadata(folder)?;
    if !metadata.is_dir() || super::scan::link(&metadata) {
        return Err("The case directory is unavailable or redirected.".into());
    }
    let dest = base.join(folder).canonicalize()?;
    if !dest.starts_with(&base) {
        return Err("The destination is outside the investigation.".into());
    }
    if !source.is_empty() {
        let input = Path::new(source).canonicalize()?;
        if input.is_dir() && dest.starts_with(&input) {
            return Err("The case output folder is inside the selected evidence. Use a separate case folder.".into());
        }
    }
    Ok(root.open_dir(folder)?)
}
pub(super) fn record(job: &Job, started: String, duration: Duration, reply: &Response) -> Value {
    let result = reply.as_ref().ok();
    json!({
        "source": if job.language == Language::Sql {""} else {&job.source},
        "volume": job.volume,
        "volume_folder": job.volume_folder,
        "selection": job.selection,
        "language": job.language,
        "environment":if job.language==Language::Sql {"SQLite (read-only)".to_string()} else {format!("Script Lab {} / Linux x64 / WHPX",runtime::VERSION)},
        "diagnostics":result.and_then(|v|v.get("diagnostics")),
        "time_notice":result.and_then(|v|v.get("time_notice")),
        "code": job.code,
        "mount":job.mount, "terminal":job.terminal, "cwd":result.and_then(|v|v.get("cwd")),
        "sha256": format!("{:x}", Sha256::digest(job.code.as_bytes())),
        "started": started,
        "elapsed": duration.as_millis(),
        "error": reply.as_ref().err().map(String::as_str).or_else(||result?.get("error")?.as_str()),
        "access_log":result.and_then(|v|v.get("access_log")),
        "access_error":result.and_then(|v|v.get("access_error")),
        "warnings":result.and_then(|v|v.get("warnings")),
        "exclusions":result.and_then(|v|v.get("exclusions")),
        "matched": result.and_then(|v| v.get("matched")),
        "skipped": result.and_then(|v| v.get("skipped")),
        "excluded": result.and_then(|v| v.get("excluded")),
        "checked": result.and_then(|v| v.get("checked")),
        "rows": result.and_then(|v| v.get("rows")?.as_array()).map(Vec::len),
        "more": result.and_then(|v| v.get("more")),
        "preview_sha256": result.and_then(|v| serde_json::to_vec(v).ok())
            .map(|data|format!("{:x}",Sha256::digest(data)))
    })
}
fn write_new(dir: &Dir, name: &str, bytes: &[u8]) -> Result<()> {
    let mut file = dir.open_with(name, OpenOptions::new().write(true).create_new(true))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
fn name(ext: &str) -> String {
    format!(
        "ScriptLab-{}.{}",
        Utc::now().format("%Y%m%d-%H%M%S-%9f"),
        ext
    )
}
pub(super) fn access_log(
    case: &str,
    source: &str,
) -> Result<(String, io::BufWriter<cap_std::fs::File>)> {
    let dir = area(case, "AUDIT", source)?;
    let file = name("access.jsonl");
    let output = dir.open_with(&file, OpenOptions::new().write(true).create_new(true))?;
    Ok((format!("AUDIT/{file}"), io::BufWriter::new(output)))
}
pub(super) fn save(job: &Job, record: &Value) -> Result<()> {
    let dir = area(
        &job.case,
        "AUDIT",
        if job.language == Language::Sql {
            ""
        } else {
            &job.source
        },
    )?;
    write_new(&dir, &name("json"), &serde_json::to_vec_pretty(record)?)
}
pub(super) fn history(case: &str) -> Result<Value> {
    let dir = area(case, "AUDIT", "")?;
    let mut files = Vec::new();
    for entry in dir.entries()? {
        let entry = entry?;
        let n = entry.file_name();
        if n.to_str()
            .is_some_and(|n| n.starts_with("ScriptLab-") && n.ends_with(".json") && n.len() < 80)
        {
            files.push(n);
        }
    }
    files.sort();
    let mut entries = vec![];
    for file in files.into_iter().rev().take(40) {
        let Ok(m) = dir.symlink_metadata(&file) else {
            continue;
        };
        if super::scan::link(&m) || !m.is_file() || m.len() > 2 * 1024 * 1024 {
            continue;
        }
        let Ok(input) = dir.open(file) else { continue };
        if let Ok(v) = serde_json::from_reader::<_, Value>(input.take(2 * 1024 * 1024)) {
            if v["code"].as_str().is_some_and(|s| {
                s.len() <= 262144 && v["sha256"] == format!("{:x}", Sha256::digest(s.as_bytes()))
            }) {
                entries.push(v)
            }
        }
    }
    Ok(Value::Array(entries))
}
#[tauri::command]
pub(crate) async fn lab_history(case_path: String) -> Response {
    tauri::async_runtime::spawn_blocking(move || history(&case_path).map_err(|e| e.to_string()))
        .await
        .map_err(|e| e.to_string())?
}
pub(super) fn csv(value: &str) -> String {
    let prefix = if value
        .trim_start_matches(|c: char| c.is_whitespace() || c.is_control() || c == '\u{feff}')
        .starts_with(['=', '+', '-', '@'])
        || value.starts_with(['\t', '\n', '\r'])
    {
        "'"
    } else {
        ""
    };
    format!("\"{prefix}{}\"", value.replace('"', "\"\""))
}
fn read_script(path: &Path) -> Result<String> {
    let ext = path
        .extension()
        .and_then(|x| x.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if !path.is_absolute() || !matches!(ext.as_str(), "ps1" | "sh" | "zsh" | "py" | "sql") {
        return Err("Select a PowerShell, Bash, Zsh, Python or SQL script.".into());
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.contains(':'))
        .ok_or("Select a script file.")?;
    let dir = Dir::open_ambient_dir(
        path.parent().ok_or("Select a script file.")?,
        cap_std::ambient_authority(),
    )?;
    let meta = dir.symlink_metadata(name)?;
    if !meta.is_file() || super::scan::link(&meta) {
        return Err("Choose a regular script file.".into());
    }
    let mut bytes = vec![];
    dir.open(name)?.take(262145).read_to_end(&mut bytes)?;
    if bytes.len() > 262144 {
        return Err("Choose a script up to 256 KiB.".into());
    }
    let encoding = "Use UTF-8 or UTF-16 with a byte order mark.";
    let text = if bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff]) {
        if bytes.len() % 2 != 0 {
            return Err(encoding.into());
        }
        let words = bytes[2..]
            .chunks_exact(2)
            .map(|chunk| {
                if bytes[0] == 255 {
                    u16::from_le_bytes([chunk[0], chunk[1]])
                } else {
                    u16::from_be_bytes([chunk[0], chunk[1]])
                }
            })
            .collect::<Vec<_>>();
        String::from_utf16(&words).map_err(|_| encoding)?
    } else {
        std::str::from_utf8(bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&bytes))
            .map_err(|_| encoding)?
            .to_owned()
    };
    if text.contains('\0') {
        return Err(encoding.into());
    }
    if text.len() > 262144 {
        return Err("The UTF-8 script exceeds 256 KiB.".into());
    }
    Ok(text.replace("\r\n", "\n").replace('\r', "\n"))
}
#[tauri::command]
pub(crate) async fn lab_open(path: String) -> std::result::Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        read_script(Path::new(&path)).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}
#[tauri::command]
pub(crate) async fn lab_export(
    case_path: String,
    source: String,
    kind: String,
    script: Option<String>,
    rows: Option<Vec<Vec<String>>>,
) -> Response {
    tauri::async_runtime::spawn_blocking(move || {
        let dir = area(&case_path, "OUTPUT", &source).map_err(|e| e.to_string())?;
        let data = match kind.as_str() {
            "ps1" | "sh" | "zsh" | "py" | "sql" => script
                .filter(|s| !s.is_empty() && s.len() <= 262144)
                .ok_or("Choose a non-empty script up to 256 KiB.")?,
            "csv" => {
                let mut data = String::from("\u{feff}");
                for row in rows
                    .filter(|r| r.len() <= 2001)
                    .ok_or("Choose a result set.")?
                {
                    if row.len() > 48 || data.len() > 8_000_000 {
                        return Err("Export is too large.".into());
                    }
                    data.push_str(&row.iter().map(|s| csv(s)).collect::<Vec<_>>().join(","));
                    data.push_str("\r\n");
                }
                data
            }
            _ => return Err("Invalid file type.".into()),
        };
        let file = name(&kind);
        write_new(&dir, &file, data.as_bytes()).map_err(|e| e.to_string())?;
        Ok(json!(format!("OUTPUT/{file}")))
    })
    .await
    .map_err(|e| e.to_string())?
}

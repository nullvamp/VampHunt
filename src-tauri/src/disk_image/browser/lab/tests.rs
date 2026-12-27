use super::*;
use std::{fs, path::PathBuf};
use Language::{Bash, Sql};
#[test]
fn opening_script_reads_text_only() {
    let tmp = tempfile::tempdir().unwrap();
    let read = |name: &str, data: &[u8]| {
        let path = tmp.path().join(name);
        fs::write(&path, data).unwrap();
        tauri::async_runtime::block_on(history::lab_open(path.display().to_string()))
    };
    assert_eq!(
        read("script.PS1", &[0xff, 0xfe, b'#', 0, b'a', 0]).unwrap(),
        "#a"
    );
    assert_eq!(
        read("test.sh", b"not a supported command\r\n").unwrap(),
        "not a supported command\n"
    );
    assert!(read("data.exe", b"text").is_err());
    assert_eq!(
        read("test.ZSH", b"print $ZSH_VERSION\r\n").unwrap(),
        "print $ZSH_VERSION\n"
    );
    assert!(read("invalid.sql", &[0xff, 0xfe, 0x41]).is_err());
    assert!(read("long.sh", &vec![b'x'; 262145]).is_err());
}
#[test]
fn reopen_history_and_export_only_to_case_output() {
    let (tmp, source) = sample();
    let case = crate::cases::create_case(
        tmp.path().display().to_string(),
        "Run history".into(),
        "Analyst".into(),
    )
    .unwrap();
    let mut job = query(&source, Bash, "find . -type f | wc -l");
    job.case = case.path.clone();
    let result = json!({"matched":3,"skipped":0,"more":false,"rows":[["3"]]});
    let entry = history::record(
        &job,
        Utc::now().to_rfc3339(),
        Duration::from_millis(5),
        &Ok(result),
    );
    history::save(&job, &entry).unwrap();
    let reopened = crate::cases::open_case(case.path.clone()).unwrap();
    assert_eq!(
        tauri::async_runtime::block_on(history::lab_history(reopened.path.clone())).unwrap(),
        json!([entry])
    );
    let export = |input: &str| {
        tauri::async_runtime::block_on(history::lab_export(
            reopened.path.clone(),
            input.into(),
            "csv".into(),
            None,
            Some(vec![
                vec!["Count".into(), "Value".into()],
                vec!["3".into(), "=1+1".into()],
            ]),
        ))
    };
    assert!(export(&case.path).is_err());
    assert!(export(tmp.path().to_str().unwrap()).is_err());
    let one = export(&job.source).unwrap();
    let two = export(&job.source).unwrap();
    assert_ne!(one, two);
    let name = one.as_str().unwrap();
    assert!(name.starts_with("OUTPUT/ScriptLab-"));
    let csv = fs::read_to_string(Path::new(&case.path).join(name)).unwrap();
    assert!(csv.contains("\"3\",\"'=1+1\""));
    let dir = Path::new(&case.path).join("AUDIT");
    let path = fs::read_dir(dir)
        .unwrap()
        .flatten()
        .find(|e| e.file_name().to_string_lossy().starts_with("ScriptLab-"))
        .unwrap()
        .path();
    let mut altered = entry;
    altered["code"] = json!("changed");
    fs::write(path, serde_json::to_vec(&altered).unwrap()).unwrap();
    assert_eq!(history::history(&case.path).unwrap(), json!([]));
    assert_eq!(fs::read_dir(&source).unwrap().count(), 2);
    let script = tauri::async_runtime::block_on(history::lab_export(
        reopened.path.clone(),
        job.source.clone(),
        "zsh".into(),
        Some("print $ZSH_VERSION".into()),
        None,
    ))
    .unwrap();
    assert!(script.as_str().unwrap().ends_with(".zsh"));
    for i in 1..12 {
        fs::create_dir(source.join(format!("Sub Folder {i}"))).unwrap();
    }
    let mut reader = scan::Reader::new(&job).unwrap();
    let rows = reader.list(1, 0).unwrap();
    for folder in rows[0]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row[2] == true)
    {
        for _ in 0..2 {
            reader.failure(
                &json!(["list", folder[0], 0]),
                &io::Error::from(io::ErrorKind::PermissionDenied),
            );
        }
    }
    let table = reader.finish().unwrap();
    assert_eq!(table.warnings.len(), 8);
    let log =
        fs::read_to_string(Path::new(&case.path).join(table.access_log.as_ref().unwrap())).unwrap();
    assert_eq!(log.lines().count(), 12);
    assert!(log.contains("/evidence/Sub Folder") && log.contains("Permission denied"));
    let failed = bridge::result(table, "1 0  YWJj").unwrap();
    assert!(failed.error.is_some() && failed.rows.is_empty() && failed.skipped == 12);
}
fn sample() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("source");
    fs::create_dir_all(root.join("Sub Folder")).unwrap();
    fs::write(root.join("note.txt"), b"example").unwrap();
    fs::write(root.join("Sub Folder/a.TXT"), b"test\nTest\n").unwrap();
    fs::write(root.join("Sub Folder/b.bin"), [0, 1, 2]).unwrap();
    (tmp, root)
}
fn query(path: &Path, language: Language, code: &str) -> Job {
    Job {
        case: path.display().to_string(),
        source: path.display().to_string(),
        volume: None,
        volume_folder: None,
        selection: None,
        language,
        code: code.to_owned(),
        mount: None,
        terminal: None,
    }
}
#[test]
fn only_read_listed_handles_and_fail_on_change() {
    let (_t, dir) = sample();
    let mut reader = scan::Reader::new(&query(&dir, Bash, "")).unwrap();
    assert!(reader.read(0, 0, 10).is_err());
    assert!(reader.read(2, 0, 10).is_err());
    let files = reader.list(1, 0).unwrap();
    let id = files[0]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f[1] == "note.txt")
        .unwrap()[0]
        .as_u64()
        .unwrap() as usize;
    assert!(reader.read(id, 0, 131073).is_err());
    assert_eq!(reader.read(id, 0, 7).unwrap(), "ZXhhbXBsZQ==");
    assert!(reader.list(1, 512).is_err());
    fs::write(dir.join("note.txt"), "different").unwrap();
    assert!(reader.read(id, 0, 5).is_err());
}
#[test]
fn image_selection_and_timestamp_fidelity() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("image.dd");
    let original = crate::disk_image::tests::fat();
    fs::write(&file, &original).unwrap();
    let mut j = query(&file, Bash, "");
    j.volume = Some(0);
    assert!(scan::Reader::new(&j).is_err());
    j.selection = Some(Image::open(&file).unwrap().inputs.selection_stamp());
    j.volume_folder = Some("Volume-03".into());
    assert!(scan::Reader::new(&j).is_err());
    j.volume_folder = Some("Volume-01".into());
    let mut reader = scan::Reader::new(&j).unwrap();
    let lookup = |rows: Value, name: &str| {
        rows[0]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f[1] == name)
            .unwrap()
            .clone()
    };
    let dir = lookup(reader.list(1, 0).unwrap(), "etc");
    let f = lookup(
        reader.list(dir[0].as_u64().unwrap() as usize, 0).unwrap(),
        "os-release",
    );
    assert_eq!(f[4], 0);
    assert_eq!(
        reader.read(f[0].as_u64().unwrap() as usize, 0, 9).unwrap(),
        "SUQ9ZGViaWFu"
    );
    assert!(reader.finish().unwrap().time_notice.is_some());
    assert_eq!(fs::read(file).unwrap(), original);
}
#[test]
fn outputs_retain_diagnostics_and_structured_fields() {
    let plain = bridge::result(Table::default(), "0 1 eAo= YWJj").unwrap();
    assert!(plain.more);
    assert_eq!(plain.diagnostics.as_deref(), Some("abc"));
    assert_eq!(plain.rows[0][0], "x");
    let grid = bridge::result(Table::default(), "0 0 eyJuIjoxfQ== ").unwrap();
    assert_eq!(grid.columns[0], "n");
    assert_eq!(grid.rows[0][0], "1");
    assert!(bridge::result(Table::default(), "1 0  YWJj").is_err());
}
#[test]
fn case_helpers_keep_mft_times_names_and_zones_on_the_correct_volume() {
    use rusqlite::Connection;
    let temp = tempfile::tempdir().unwrap();
    let case = crate::cases::create_case(
        temp.path().display().to_string(),
        "Source data".into(),
        "Lab".into(),
    )
    .unwrap();
    let root = Path::new(&case.path);
    let parser = root.join("PROCESSED/test.db");
    let db = Connection::open(&parser).unwrap();
    db.execute_batch("
    CREATE TABLE mft_records(record_number,volume_letter);
    INSERT INTO mft_records VALUES(3,'C');
    CREATE TABLE mft_file_names(record_number,volume_letter,is_primary,created);
    INSERT INTO mft_file_names VALUES(3,'D',1,'different volume'),(3,'C',0,'alias'),(3,'C',1,'original');
    CREATE TABLE mft_standard_info(record_number,volume_letter,created);
    INSERT INTO mft_standard_info VALUES(3,'D','unrelated'),(3,'C','standard');
    CREATE TABLE mft_data_attributes(record_number,volume_letter);
    INSERT INTO mft_data_attributes VALUES(3,'D'),(3,'C');
    CREATE TABLE mft_zone_identifiers(stream_rowid,zone_id);
    INSERT INTO mft_zone_identifiers VALUES(1,2),(2,3);").unwrap();
    let events = Connection::open(crate::paths::case_database(root).unwrap()).unwrap();
    events.execute_batch("CREATE TABLE events(id INTEGER PRIMARY KEY,source_database,source_table,source_sql_rowid);").unwrap();
    events
        .execute(
            "INSERT INTO events VALUES(1,?,'mft_records',1)",
            [parser.to_str().unwrap()],
        )
        .unwrap();
    let mut views = case::Views::default();
    let page = views.page(&case.path, "mft", 0).unwrap();
    assert_eq!(page[0]["SI_Created"], "standard");
    assert_eq!(page[0]["FN_Created"], "original");
    assert_eq!(page[0]["FN_Accessed"], Value::Null);
    assert_eq!(page[0]["FileNames"].as_array().unwrap().len(), 2);
    assert_eq!(page[0]["ZoneIdentifiers"][0]["zone_id"], 3);
    assert!(views.page(&case.path, "file", 0).is_err());
    assert_eq!(views.page(&case.path, "mft", 1).unwrap(), json!([]));
}
#[test]
fn read_only_sql_and_reproducible_history() {
    let temp = tempfile::tempdir().unwrap();
    let case = crate::cases::create_case(
        temp.path().display().to_string(),
        "Script test".into(),
        "Lab".into(),
    )
    .unwrap();
    let root = Path::new(&case.path);
    let path = crate::paths::case_database(root).unwrap();
    rusqlite::Connection::open(&path).unwrap().execute_batch("CREATE TABLE events(id INTEGER PRIMARY KEY,summary TEXT); INSERT INTO events VALUES(1,'a'),(2,'b');CREATE TABLE secret(test);").unwrap();
    let job = query(root, Sql, "SELECT count(*) AS n FROM events;");
    let data = execute(query(root, Sql, &job.code)).unwrap();
    assert_eq!(data["rows"], json!([["2"]]));
    for code in [
        "SELECT * FROM secret",
        "UPDATE events SET summary='oops'",
        "PRAGMA user_version",
        "SELECT 1; DELETE FROM events",
        "SELECT load_extension('tmp')",
        "SELECT randomblob(11111111)",
        "WITH a AS (SELECT 1) DELETE FROM events",
    ] {
        assert!(execute(query(root, Sql, code)).is_err(), "{code}");
    }
    let r = history::record(
        &job,
        Utc::now().to_rfc3339(),
        Duration::from_secs(1),
        &Ok(data),
    );
    history::save(&job, &r).unwrap();
    assert_eq!(history::history(&case.path).unwrap()[0], r);
    assert!(history::save(&query(root, Bash, "find ."), &r).is_err());
    assert_eq!(history::csv(" =1+1"), "\"' =1+1\"");
}

#[test]
fn selects_wrapped_system_and_confines_drive_aliases() {
    let (_tmp, source) = sample();
    for path in ["Host/C$/Windows/Temp", "Host/D/Reports", "Host/C$/Users"] {
        fs::create_dir_all(source.join(path)).unwrap();
    }
    let data =
        layout::inspect(serde_json::from_value(json!({"source":source,"image":false})).unwrap())
            .unwrap();
    assert_eq!(data["roots"][0]["path"], "Host/C$");
    assert_eq!(data["roots"][0]["drive"], "C");
    assert_eq!(data["roots"][0]["system"], "Windows");
    let mut m: Mount = serde_json::from_value(
        json!({"root":"Host/C$","drive":"C","system":"Windows","siblings":{"D":"Host/D"}}),
    )
    .unwrap();
    assert!(m.validate().is_ok());
    m.start = vec!["Windows".into(), "Temp".into()];
    assert!(m.validate().is_ok());
    for unsafe_part in ["..", ".", "x/y", "E:", "a\\b", "a\nb"] {
        m.start = vec![unsafe_part.into()];
        assert!(m.validate().is_err());
    }
    m.start.clear();
    m.siblings.insert("D".into(), "Other/D".into());
    assert!(m.validate().is_err());
    m.siblings.clear();
    for path in ["../host", "/etc", "X:", "a\\b", "x//y", ".", "a/../b"] {
        m.root = path.into();
        assert!(m.validate().is_err());
    }
}
#[test]
fn path_suggestions_respect_shell_case_and_never_leave_source() {
    let (_tmp, source) = sample();
    let inspect = |lang: &str, path: Vec<&str>, prefix: &str| {
        layout::inspect(
            serde_json::from_value(json!({
                "source":source,"image":false,
                "completion":{"language":lang,"components":path,"prefix":prefix}
            }))
            .unwrap(),
        )
    };
    assert_eq!(
        inspect("powershell", vec!["sub FOLDER"], "A.").unwrap(),
        json!([{"name":"a.TXT","folder":false}])
    );
    assert!(inspect("zsh", vec!["sub folder"], "a").is_err());
    assert!(inspect("bash", vec![".."], "").is_err());
    assert!(inspect("powershell", vec!["C:\\Windows"], "").is_err());
    assert_eq!(inspect("bash", vec![], "Sub").unwrap()[0]["folder"], true);
}
#[test]
fn scopes_sessions_to_the_case_shell_and_mount() {
    let (_tmp, source) = sample();
    let mut j = query(&source, Bash, "pwd");
    j.terminal = Some(uuid::Uuid::new_v4().to_string());
    let key = terminal::scope(&j);
    j.code = "cd /var".into();
    assert_eq!(key, terminal::scope(&j));
    j.case.push('2');
    assert_ne!(key, terminal::scope(&j));
    j.case.pop();
    j.language = Language::PowerShell;
    assert_ne!(key, terminal::scope(&j));
    j.language = Bash;
    j.mount =
        Some(serde_json::from_value(json!({"root":"","drive":"C","system":"Linux"})).unwrap());
    assert_ne!(key, terminal::scope(&j));
}

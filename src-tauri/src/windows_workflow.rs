//! Exercise the same pinned parser, discovery, job runner and report writer as the desktop app.
use super::*;
use rusqlite::Connection;
use std::{fs, path::Path};

#[test]
fn file_history_keeps_source_times_and_ambiguous_paths_separate() {
    let temp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        temp.path().display().to_string(),
        "File history".into(),
        "Test".into(),
    )
    .unwrap();
    let root = Path::new(&case.path);
    let target = paths::case_database(root).unwrap();
    for (parser, sql, count) in [
        (
            "mft",
            r"CREATE TABLE mft_source(source_path);
        INSERT INTO mft_source VALUES('Host\D\$MFT');
        CREATE TABLE mft_records(record_number,volume_letter,file_name,reconstructed_path,path_status,in_use,modified_time,created_time,ads_count);
        INSERT INTO mft_records VALUES(42,'D:','Review.exe','D:\Work\Review.exe','MFT snapshot',1,'2026-02-01 01:00:00 UTC','2026-02-01 00:00:00 UTC',1);
        CREATE TABLE mft_file_names(record_number,volume_letter,file_name,reconstructed_path,is_primary,namespace,parent_record,parent_sequence,created,modified,accessed,mft_modified);
        INSERT INTO mft_file_names VALUES(42,'D:','Review.exe','D:\Work\Review.exe',1,1,9,3,'2026-02-04 00:00:00 UTC',NULL,NULL,NULL),
           (42,'D:','Alt.exe','D:\Alt.exe',0,1,5,5,'2026-02-12 00:00:00 UTC',NULL,NULL,NULL);
        CREATE TABLE mft_data_attributes(record_number,volume_letter,file_name,attribute_name,size);
        INSERT INTO mft_data_attributes VALUES(42,'D:','Review.exe','review',12);",
            3,
        ),
        (
            "usn",
            r"CREATE TABLE journal_source(journal_path,mft_path);
        INSERT INTO journal_source VALUES('Host\D\$J','Host\D\$MFT');
        CREATE TABLE journal_events(volume_letter,usn,timestamp,reason,filename,frn);
        INSERT INTO journal_events VALUES('D:',1,NULL,'RENAME_NEW_NAME','Review.exe','42-1'),('D:',2,NULL,'FILE_CREATE','lost.txt','43-1');
        CREATE TABLE journal_paths(volume_letter,usn,reconstructed_path,path_status);
        INSERT INTO journal_paths VALUES('D:',1,'D:\Work\Review.exe','MFT snapshot'),('D:',2,NULL,'parent sequence mismatch');",
            2,
        ),
    ] {
        let dir = root.join("PROCESSED").join(parser);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("source.db");
        Connection::open(&file).unwrap().execute_batch(sql).unwrap();
        assert_eq!(normalize::normalize(parser, &file, &target).unwrap(), count);
        assert_eq!(normalize::normalize(parser, &file, &target).unwrap(), 0);
    }
    let db = investigation::database(&case.path).unwrap();
    let number = |sql| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(
        number(r"SELECT event_count FROM entities WHERE value='D:\Work\Review.exe'"),
        2
    );
    assert_eq!(
        number("SELECT count(*) FROM events WHERE path='lost.txt'"),
        1
    );
    assert_eq!(number("SELECT count(*) FROM events WHERE event_type IN ('alternate_name','named_stream') AND timestamp_utc IS NULL"),2);
    assert_eq!(number("SELECT count(*) FROM relationships"), 3);
    for offset in 0..5 {
        let event_id = db
            .query_row(
                "SELECT id FROM events ORDER BY id LIMIT 1 OFFSET ?",
                [offset],
                |row| row.get(0),
            )
            .unwrap();
        let source = investigation::event_source_record(case.path.clone(), event_id).unwrap();
        if source.table == "mft_records" {
            assert_eq!(source.fields["filename_created"], "2026-02-04 00:00:00 UTC");
            assert_eq!(source.fields["named_streams"], "review");
        }
        if source.table.starts_with("mft_") {
            let detail = serde_json::to_value(source.mft.unwrap()).unwrap();
            assert_eq!(detail["record"]["created_time"], "2026-02-01 00:00:00 UTC");
            assert_eq!(detail["names"][1]["file_name"], "Alt.exe");
            assert_eq!(
                detail["names"][1]["selected"] == 1,
                source.table == "mft_file_names"
            );
            assert_eq!(detail["streams"][0]["attribute_name"], "review");
        }
    }
    let rules = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("rules");
    assert_eq!(
        detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
        2
    );
    assert_eq!(
        number("SELECT count(*) FROM detection_leads WHERE rule_id IN ('VH-MFT-001','VH-MFT-002')"),
        2
    );
}

#[test]
fn mft_zone_uses_the_imported_stream_for_this_record_and_volume() {
    use sha2::{Digest, Sha256};
    let temp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        temp.path().display().to_string(),
        "MFT".into(),
        "Test".into(),
    )
    .unwrap();
    let root = Path::new(&case.path);
    let collection = root.join("EVIDENCE/Disk-123");
    let input = collection.join("Volume-01/$MFT");
    fs::create_dir_all(input.parent().unwrap()).unwrap();
    let zone = b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://example.invalid/download?a=1\r\n";
    let path = "Streams/Volume-01/Record-42-7-13/Zone.Identifier";
    fs::create_dir_all(collection.join(path).parent().unwrap()).unwrap();
    fs::write(collection.join(path), zone).unwrap();
    let entry = serde_json::json!({"stream":{"method":"ntfs_stream","record":42,"attribute":7,"name":"Zone.Identifier"},
        "path":path, "bytes":zone.len(),"sha256":format!("{:x}",Sha256::digest(zone))});
    fs::write(root.join("AUDIT/Disk-123.files.jsonl"), entry.to_string()).unwrap();
    // A valid 1 KiB FILE record with a nonresident named $DATA attribute.
    let mut bytes = [0u8; 1024];
    bytes[..4].copy_from_slice(b"FILE");
    bytes[4] = 48;
    bytes[6] = 3;
    bytes[16] = 1;
    bytes[20] = 56;
    bytes[22] = 1;
    bytes[24] = 160;
    bytes[29] = 4;
    bytes[44] = 42;
    let a = &mut bytes[56..152];
    a[0] = 128;
    a[4] = 96;
    a[8] = 1;
    a[9] = 15;
    a[10] = 64;
    a[14] = 7;
    a[48] = zone.len() as u8;
    for (i, b) in b"Zone.Identifier".iter().enumerate() {
        a[64 + 2 * i] = *b;
    }
    bytes[152..156].fill(255);
    fs::write(&input, bytes).unwrap();
    let parser =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("binaries/vamparser-x86_64-pc-windows-msvc.exe");
    jobs::run_parser_blocking(
        case.path.clone(),
        collection.display().to_string(),
        input.display().to_string(),
        parser.display().to_string(),
        "mft".into(),
    )
    .unwrap();
    let case = cases::open_case(case.path).unwrap();
    for query in ["ZoneId=3", "example.invalid"] {
        let filter = serde_json::from_value(serde_json::json!({
            "search":query, "artifact_type":[], "event_type":[], "host":[], "user":[],
            "from_utc":"", "to_utc":"", "page":0, "page_size":100
        }))
        .unwrap();
        let page =
            investigation::explore_events(case.path.clone(), filter, Default::default()).unwrap();
        let result = serde_json::to_value(page).unwrap();
        assert_eq!(result["total"], 1);
        assert_eq!(result["rows"][0]["event_type"], "named_stream");
    }
    let db = investigation::database(&case.path).unwrap();
    for table in ["mft_records", "mft_data_attributes"] {
        let (id, summary): (i64, String) = db
            .query_row(
                "SELECT id,summary FROM events WHERE source_table=?",
                [table],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        if table == "mft_data_attributes" {
            assert!(summary.contains("ZoneId=3 · https://example.invalid/download?a=1"));
        }
        let source = investigation::event_source_record(case.path.clone(), id).unwrap();
        let detail = serde_json::to_value(source.mft.unwrap()).unwrap();
        assert_eq!(detail["streams"][0]["zone_id"], 3);
        assert_eq!(detail["streams"][0]["source_path"], path);
        assert_eq!(detail["streams"][0]["sha256"], entry["sha256"]);
    }
}

#[test]
fn remote_sessions_require_shared_log_host_sid_id_and_a_short_time_window() {
    let temp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        temp.path().display().to_string(),
        "Remote sessions".into(),
        "Test".into(),
    )
    .unwrap();
    let root = Path::new(&case.path);
    let dir = root.join("PROCESSED").join("evtx");
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("events.db");
    let db = Connection::open(&file).unwrap();
    db.execute_batch("CREATE TABLE evtx_events(SourceFile TEXT,RecordID INTEGER,Computer TEXT,EventID INTEGER,Channel TEXT,Provider TEXT,UserID TEXT,EventTimestampUTC TEXT,EventData TEXT,RawJSON TEXT);
        CREATE TABLE evtx_activity(source_file TEXT,record_id INTEGER,kind TEXT,account TEXT,summary TEXT);").unwrap();
    let provider = "Microsoft-Windows-Security-Auditing";
    let good = serde_json::json!({"SubjectLogonId":"0xC","SubjectUserSid":"S-1-5-21-88","PrivilegeList":"Demo privilege"});
    for (i,(log,host,p,sec,id,data)) in [
        ("A","LAB",provider,"10:00:00",4624,serde_json::json!({"TargetLogonId":"0x000c","TargetUserName":"Mira","TargetUserSid":"S-1-5-21-88","LogonType":10})),
        ("B","LAB",provider,"10:00:05",4672,good.clone()),
        ("A","DESK",provider,"10:00:06",4672,good.clone()),
        ("A","LAB","Other","10:00:07",4672,good.clone()),
        ("A","LAB",provider,"10:01:00.001",4672,good.clone()),
        ("A","LAB",provider,"10:00:02",4672,serde_json::json!({"SubjectLogonId":"0xC","SubjectUserSid":"S-1-5-21-11"})),
        ("A","LAB",provider,"10:00:02",4672,serde_json::json!({"SubjectLogonId":"0xB","SubjectUserSid":"S-1-5-21-88"})),
        ("A","LAB",provider,"10:00:01",4625,serde_json::json!({"TargetUserName":"Mira","LogonType":10})),
        ("A","lab",provider,"09:59:59",4672,good),
    ].into_iter().enumerate(){
        db.execute("INSERT INTO evtx_events VALUES(?,?,?,?,'Security',?,'S-1-0-0',?,?,'{}')",
            rusqlite::params![log,i,host,id,p,format!("2026-12-21T{sec}Z"),data.to_string()]).unwrap();
    }
    db.execute_batch("INSERT INTO evtx_activity VALUES('A',0,'remote_logon','Mira','Successful remote logon'),('A',7,'remote_logon_failed','Mira','Failed remote logon')").unwrap();
    drop(db);
    let target = paths::case_database(root).unwrap();
    assert_eq!(normalize::normalize("evtx", &file, &target).unwrap(), 9);
    let rules = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("rules");
    assert_eq!(
        detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
        1
    );
    assert_eq!(
        detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
        0
    );
    let db = investigation::database(&case.path).unwrap();
    let n = |sql| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(
        n("SELECT sum(event_count) FROM relationships WHERE relation='logged_on'"),
        1
    );
    assert_eq!(n("SELECT count(*) FROM detection_lead_events l JOIN events e ON e.id=l.event_id
        JOIN detection_leads d ON d.id=l.lead_id WHERE d.rule_id='VH-WIN-006' AND e.source_row_id IN ('A:0','A:8')"),2);
    let html =
        fs::read_to_string(reports::generate_html_report(case.path, vec![], vec![], None).unwrap())
            .unwrap();
    assert!(html.contains("Demo privilege") && html.contains("VH-WIN-006"));
}

#[test]
fn wmi_companions_are_imported_once_and_incomplete_sets_are_identified() {
    let temp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        temp.path().display().to_string(),
        "WMI".into(),
        "Test".into(),
    )
    .unwrap();
    let r = temp.path().join("Repository");
    fs::create_dir(&r).unwrap();
    let main = r.join("OBJECTS.DATA");
    fs::write(&main, [2; 64]).unwrap();
    let inventory = || evidence::inventory_evidence_blocking(r.display().to_string()).unwrap();
    assert!(inventory().artifacts[0].parser.is_empty());
    for file in ["INDEX.BTR", "MAPPING1.MAP", "MAPPING3.MAP", "unrelated.txt"] {
        fs::write(r.join(file), [1; 64]).unwrap();
    }
    let imported =
        evidence::import_evidence_blocking(case.path, main.display().to_string()).unwrap();
    assert_eq!(
        fs::read_dir(&imported.path)
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name() != "evidence-import.json")
            .count(),
        4
    );
    let inv = evidence::inventory_evidence_blocking(imported.path).unwrap();
    assert_eq!(inv.artifacts.len(), 1);
    assert_eq!(inv.artifacts[0].parser, "wmi");
    assert_eq!(inv.profile.system, platform::System::Windows);
}

#[test]
fn old_event_sources_remain_inspectable_and_do_not_invent_logons() {
    let t = tempfile::tempdir().unwrap();
    let db = t.path().join("case.db");
    let source = t.path().join("old.db");
    Connection::open(&source).unwrap().execute_batch("CREATE TABLE evtx_events(EventTimestampUTC TEXT,Computer TEXT,UserID TEXT,Provider TEXT,EventID INTEGER,SourceFile TEXT,RecordID INTEGER);
        INSERT INTO evtx_events VALUES(NULL,'Host','User','Other',123,'Example.evtx',4)").unwrap();
    assert_eq!(normalize::normalize("evtx", &source, &db).unwrap(), 1);
    assert_eq!(
        Connection::open(db)
            .unwrap()
            .query_row(
                "SELECT count(*) FROM relationships WHERE relation='logged_on'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
}

#[test]
fn registry_history_keeps_saved_rdp_targets_separate_from_logons() {
    let tmp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        tmp.path().display().to_string(),
        "Registry review".into(),
        "Test".into(),
    )
    .unwrap();
    let root = Path::new(&case.path);
    let dir = root.join("PROCESSED").join("registry");
    fs::create_dir_all(&dir).unwrap();
    let reg = dir.join("records.db");
    let db = paths::case_database(root).unwrap();
    Connection::open(&reg).unwrap().execute_batch(r"CREATE TABLE registry_values(Hive TEXT,KeyPath TEXT,ValueName TEXT,ValueData TEXT);
        INSERT INTO registry_values VALUES('SYSTEM','Root\ControlSet002\Services\Demo','ImagePath','C:\Users\Public\demo.exe');
        CREATE TABLE registry_history(artifact TEXT,profile TEXT,target TEXT,application TEXT,mru_rank INTEGER,username_hint TEXT,decode_status TEXT);
        INSERT INTO registry_history VALUES('rdp_history','Mira','demo.example.test',NULL,1,NULL,'decoded'),
            ('rdp_server','Mira','demo.example.test',NULL,NULL,'DOMAIN\Other','decoded'),
            ('shellbag','Mira','C:\Demo',NULL,3,NULL,'partial'),
            ('last_visited','Mira','C:\Training','notepad.exe',1,NULL,'decoded');
        CREATE TABLE registry_usb(observed_utc TEXT,property TEXT,key_path TEXT,bus TEXT,device_name TEXT,device_id TEXT,instance_id TEXT,manufacturer TEXT,container_id TEXT,current_set INTEGER);
        INSERT INTO registry_usb VALUES('2026-11-19 00:00:00 UTC','last_arrival','USB key','USBSTOR','Demo drive','Demo','Example-ID',NULL,NULL,1);
        CREATE TABLE registry_services(hive TEXT,key_path TEXT,service_name TEXT,display_name TEXT,start_mode TEXT,account TEXT,binary_path TEXT,filename TEXT,service_dll TEXT,current_set INTEGER,key_written_utc TEXT,image_path TEXT);
        INSERT INTO registry_services VALUES('SYSTEM','Root\ControlSet002\Services\Demo','Demo',NULL,'Automatic','LocalService','C:\Users\Public\demo.exe','demo.exe',NULL,1,NULL,'C:\Users\Public\demo.exe')").unwrap();
    assert_eq!(normalize::normalize("registry", &reg, &db).unwrap(), 7);
    assert_eq!(normalize::normalize("registry", &reg, &db).unwrap(), 0);
    let conn = investigation::database(&case.path).unwrap();
    let n = |sql| conn.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(
        n("SELECT count(*) FROM relationships WHERE relation='logged_on'"),
        0
    );
    assert_eq!(n("SELECT event_count FROM relationships WHERE relation='saved_rdp_target' AND source_value='Mira'"),2);
    assert_eq!(
        n("SELECT count(*) FROM events WHERE timestamp_utc IS NOT NULL"),
        1
    );
    for (term, table) in [
        ("Username hint", "registry_history"),
        ("partial path", "registry_history"),
        ("Demo drive", "registry_usb"),
        ("LocalService", "registry_services"),
    ] {
        let rows = investigation::timeline_events(case.path.clone(), term.into(), 20).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            investigation::event_source_record(case.path.clone(), rows[0].id)
                .unwrap()
                .table,
            table
        );
    }
    let rules = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("rules");
    detections::run_correlation_scan_at_root(&rules, &case.path).unwrap();
    assert_eq!(n("SELECT count(*) FROM detection_lead_events d JOIN detection_leads l ON d.lead_id=l.id WHERE rule_id='VH-RVH-005'"),2);
    let html =
        fs::read_to_string(reports::generate_html_report(case.path, vec![], vec![], None).unwrap())
            .unwrap();
    for term in [
        "LocalService",
        "Automatic",
        "registry_services",
        "registry_values",
    ] {
        assert!(html.contains(term), "missing {term}");
    }
}

#[test]
fn defender_metadata_round_trip() {
    let temp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        temp.path().display().to_string(),
        "Defender".into(),
        "Test".into(),
    )
    .unwrap();
    let path = Path::new(&case.path).join("EVIDENCE");
    let mut b = vec![0; 40];
    b[0] = 8;
    b[4] = 8;
    b[16] = 16;
    b[20] = 30;
    for field in [
        "Magic.Version:1.2",
        "Test:Training/Example",
        "file",
        r"C:\Demo\sample.txt",
    ] {
        let bytes = field
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        b.extend((bytes.len() as u32).to_le_bytes());
        b.extend(21u32.to_le_bytes());
        b.extend(bytes);
        b.resize(b.len().next_multiple_of(8), 0);
    }
    let file = path.join("Detection");
    fs::write(&file, b).unwrap();
    let inv = evidence::inventory_evidence_blocking(path.display().to_string()).unwrap();
    assert_eq!(inv.profile.system, platform::System::Windows);
    assert_eq!(inv.artifacts[0].parser, "defender-history");
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let parser = root.join("binaries/vamparser-x86_64-pc-windows-msvc.exe");
    let result = jobs::run_parser_blocking(
        case.path.clone(),
        path.display().to_string(),
        file.display().to_string(),
        parser.display().to_string(),
        "defender-history".into(),
    )
    .unwrap();
    assert_eq!(result.normalized, 1);
    let rows = investigation::timeline_events(case.path.clone(), "sample.txt".into(), 20).unwrap();
    assert_eq!(
        investigation::event_source_record(case.path.clone(), rows[0].id)
            .unwrap()
            .table,
        "defender_history"
    );
    let rules = root.parent().unwrap().join("rules");
    assert_eq!(
        detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
        1
    );
    assert_eq!(
        detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
        0
    );
    let html =
        fs::read_to_string(reports::generate_html_report(case.path, vec![], vec![], None).unwrap())
            .unwrap();
    assert!(
        html.contains("VH-WIN-004")
            && html.contains("Test:Training/Example")
            && html.contains("sample.txt")
    );
}

#[test]
fn activity_collection_keeps_clipboard_out_of_the_report_and_links_srum_by_path() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("Activity");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("PcaAppLaunchDic.txt"),"C:\\Users\\Public\\Review.exe|2024-04-03 10:15:30.123\nC:\\Windows\\notepad.exe|2024-04-03 10:16:30.123").unwrap();
    fs::write(source.join("PcaGeneralDb0.txt"),"2024-04-03 10:15:32.123|2|C:\\Users\\Public\\Review.exe|Review|Example|1.0|00061|Abnormal exit").unwrap();
    fs::write(
        source.join("Report.wer"),
        "Version=1\nEventType=APPCRASH\nAppName=Review.exe\nAppPath=C:\\Users\\Public\\Review.exe",
    )
    .unwrap();
    let history = Connection::open(source.join("ActivitiesCache.db")).unwrap();
    history.execute_batch(r#"CREATE TABLE Activity(Id BLOB,AppId TEXT,ActivityType INTEGER,ActivityStatus INTEGER,StartTime INTEGER,Payload TEXT,ClipboardPayload TEXT);
        PRAGMA journal_mode=WAL;
        INSERT INTO Activity VALUES(zeroblob(16),'[]',5,1,1700000000,'{"contentUri":"file:///C:/Training/Notes.txt"}',NULL);
        INSERT INTO Activity VALUES(zeroblob(16),'[{"platform":"windows_win32","application":"Review.exe"}]',10,1,1700000000,'{"displayText":"Private note"}','[{"formatName":"Text","content":"UHJpdmF0ZSBub3Rl"}]');"#).unwrap();
    Connection::open(source.join("Windows.db")).unwrap().execute_batch(r"CREATE TABLE SystemIndex_1_PropertyStore_Metadata(ColumnId INTEGER PRIMARY KEY,Name TEXT,VariantType INTEGER);
        CREATE TABLE SystemIndex_1_PropertyStore(WorkId INTEGER,ColumnId INTEGER,Value BLOB,PRIMARY KEY(WorkId,ColumnId)) WITHOUT ROWID;
        INSERT INTO SystemIndex_1_PropertyStore_Metadata VALUES(1,'System.ItemPathDisplay',31),(2,'System.FileName',31);
        INSERT INTO SystemIndex_1_PropertyStore VALUES(7,1,'C:\Training\Notes.txt'),(7,2,'Notes.txt');").unwrap();
    let case = cases::create_case(
        tmp.path().join("cases").display().to_string(),
        "Activity".into(),
        "Test".into(),
    )
    .unwrap();
    let input = evidence::import_evidence_blocking(case.path.clone(), source.display().to_string())
        .unwrap()
        .path;
    drop(history);
    let inv = evidence::inventory_evidence_blocking(input.clone()).unwrap();
    assert_eq!(inv.profile.system, platform::System::Windows);
    assert_eq!(inv.artifacts.len(), 5);
    let parser =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("binaries/vamparser-x86_64-pc-windows-msvc.exe");
    for item in inv.artifacts {
        let result = jobs::run_parser_blocking(
            case.path.clone(),
            input.clone(),
            item.path,
            parser.display().to_string(),
            item.parser.clone(),
        )
        .unwrap();
        assert_eq!(
            result.status, "completed",
            "{} {}",
            item.parser, result.stderr
        );
        assert!(result.normalized > 0);
        if item.parser == "timeline" {
            let audit: serde_json::Value =
                serde_json::from_slice(&fs::read(result.audit).unwrap()).unwrap();
            assert_eq!(audit["input_files"], 2);
        }
    }
    let root = Path::new(&case.path);
    let dir = root.join("PROCESSED").join("srum");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("training.db");
    let srum = Connection::open(&path).unwrap();
    srum.execute_batch(
        "CREATE TABLE srum_records(TableName TEXT,RecordIndex INTEGER,RecordJSON TEXT)",
    )
    .unwrap();
    for (idx, folder) in ["Public", "Other"].iter().enumerate() {
        let record = serde_json::json!({"TimeStampUTC":"2024-04-03 10:30:00.000000 UTC","UserSid":"S-1-5-18",
            "AppName":format!(r"\Device\HarddiskVolume2\Users\{folder}\Review.exe"),"BytesSent":"84","BytesRecvd":"120"});
        srum.execute(
            "INSERT INTO srum_records VALUES('{973F5D5C-1D90-4944-BE8E-24B94231A174}',?,?)",
            rusqlite::params![idx, record.to_string()],
        )
        .unwrap();
    }
    drop(srum);
    let target = paths::case_database(root).unwrap();
    assert_eq!(normalize::normalize("srum", &path, &target).unwrap(), 2);
    assert_eq!(normalize::normalize("srum", &path, &target).unwrap(), 0);
    let db = investigation::database(&case.path).unwrap();
    let n = |sql| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(n("SELECT count(*) FROM events WHERE event_type='srum_network' AND user='S-1-5-18' AND summary LIKE '%received 120 bytes'"),2);
    let opened = n(
        r"SELECT id FROM events WHERE event_type='timeline_open' AND path='C:\Training\Notes.txt' AND instr(summary,path)>0",
    );
    let raw = investigation::event_source_record(case.path.clone(), opened).unwrap();
    assert_eq!(raw.fields["content_uri"], "file:///C:/Training/Notes.txt");
    assert_eq!(
        n("SELECT count(*) FROM events WHERE event_type='indexed_item' AND timestamp_utc IS NULL"),
        1
    );
    assert_eq!(
        n("SELECT count(*) FROM events WHERE summary LIKE '%Private note%'"),
        0
    );
    assert_eq!(
        n("SELECT count(*) FROM relationships WHERE relation='logged_on'"),
        0
    );
    assert_eq!(
        n("SELECT count(*) FROM sqlite_master WHERE name='detection_leads'"),
        0
    );
    let clipboard_id = n("SELECT id FROM events WHERE event_type='clipboard_history'");
    for id in db
        .prepare("SELECT id FROM events")
        .unwrap()
        .query_map([], |r| r.get::<_, i64>(0))
        .unwrap()
    {
        let id = id.unwrap();
        let row = investigation::event_source_record(case.path.clone(), id).unwrap();
        if id == clipboard_id {
            assert!(row.fields["clipboard_items"]
                .to_string()
                .contains("Private note"));
        } else {
            assert!(row
                .fields
                .get("clipboard_items")
                .is_none_or(serde_json::Value::is_null));
        }
    }
    assert_eq!(
        n("SELECT count(*) FROM events WHERE event_type='clipboard_history'"),
        1
    );
    let rules = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("rules");
    detections::run_correlation_scan_at_root(&rules, &case.path).unwrap();
    assert_eq!(
        detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
        0
    );
    assert_eq!(
        n("SELECT count(*) FROM detection_leads WHERE rule_id='VH-WIN-007'"),
        1
    );
    assert_eq!(
        n("SELECT count(*) FROM detection_leads WHERE rule_id='VH-SRUM-001'"),
        1
    );
    assert_eq!(n("SELECT count(*) FROM detection_leads l JOIN detection_lead_events d ON l.id=d.lead_id JOIN events e ON d.event_id=e.id WHERE rule_id='VH-SRUM-001' AND e.path LIKE '%Public%'"),2);
    let html = fs::read_to_string(
        reports::generate_html_report(case.path.clone(), vec![], vec![], None).unwrap(),
    )
    .unwrap();
    assert!(
        html.contains("VH-WIN-007")
            && html.contains("VH-SRUM-001")
            && !html.contains("Private note")
    );
}

#[test]
fn windows_collection_round_trip() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("Collection");
    let profile = source.join("Users").join("Mira").join("AppData");
    let ps = profile.join("Roaming").join("PSReadLine");
    let chrome = profile.join("Local/Google/Chrome/User Data/Default");
    let tasks = source.join("Windows/System32/Tasks");
    for dir in [&ps, &chrome, &tasks] {
        fs::create_dir_all(dir).unwrap();
    }
    fs::write(
        ps.join("ConsoleHost_history.txt"),
        "Get-Date\r\n# Review Invoke-Expression in the example\r\nInvoke-Expression 'Get-Location'\r\n",
    )
    .unwrap();
    fs::write(tasks.join("Morning"),r#"<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
        <RegistrationInfo><Date>2026-10-06T12:20:00+03:00</Date><URI>\Morning</URI></RegistrationInfo>
        <Principals><Principal id="owner"><UserId>S-1-5-18</UserId></Principal></Principals>
        <Triggers><LogonTrigger/></Triggers><Actions Context="owner">
        <Exec><Command>C:\Users\Public\demo.exe</Command><Arguments>&lt;demo&gt;</Arguments></Exec>
        <Exec><Command>C:\Windows\System32\notepad.exe</Command></Exec></Actions></Task>"#).unwrap();
    let history = chrome.join("History");
    let browser = Connection::open(&history).unwrap();
    browser.execute_batch(r"PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
        CREATE TABLE urls(id INTEGER PRIMARY KEY,url TEXT,title TEXT);
        CREATE TABLE visits(id INTEGER PRIMARY KEY,visit_time INTEGER,url INTEGER,from_visit INTEGER,transition INTEGER);
        CREATE TABLE downloads(id INTEGER PRIMARY KEY,start_time INTEGER,end_time INTEGER,target_path TEXT,received_bytes INTEGER,total_bytes INTEGER,state INTEGER);
        INSERT INTO urls VALUES(1,'https://example.test/visit','Page');
        INSERT INTO visits VALUES(1,11644473600123456,1,0,1);
        INSERT INTO downloads VALUES(1,11644473600123456,0,'C:\Users\Mira\Downloads\sample.pdf.EXE',100,200,2)").unwrap();
    let firefox = profile.join("places.sqlite");
    Connection::open(firefox).unwrap().execute_batch("CREATE TABLE moz_places(id INTEGER PRIMARY KEY,url TEXT,title TEXT);
        CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY,visit_date INTEGER,place_id INTEGER,from_visit INTEGER,visit_type INTEGER);
        INSERT INTO moz_places VALUES(1,'https://example.test/second','Other');
        INSERT INTO moz_historyvisits VALUES(1,123456,1,0,1)").unwrap();
    let case = cases::create_case(
        tmp.path().join("cases").display().to_string(),
        "Windows test".into(),
        "Analyst".into(),
    )
    .unwrap();
    let imported =
        evidence::import_evidence_blocking(case.path.clone(), source.display().to_string())
            .unwrap();
    drop(browser);
    let input = imported.path;
    let inv = evidence::inventory_evidence_blocking(input.clone()).unwrap();
    assert_eq!(inv.profile.system, platform::System::Windows);
    assert_eq!(inv.artifacts.len(), 4);
    evidence::save_inventory(&case.path, &input, &inv).unwrap();
    let parser =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("binaries/vamparser-x86_64-pc-windows-msvc.exe");
    for artifact in &inv.artifacts {
        let src = if artifact.parser == "scheduled-tasks" {
            input.clone()
        } else {
            artifact.path.clone()
        };
        let result = jobs::run_parser_blocking(
            case.path.clone(),
            input.clone(),
            src,
            parser.display().to_string(),
            artifact.parser.clone(),
        )
        .unwrap();
        assert_eq!(
            result.status, "completed",
            "{} {}",
            artifact.parser, result.stderr
        );
        assert!(result.normalized > 0);
        let audit: serde_json::Value =
            serde_json::from_slice(&fs::read(result.audit).unwrap()).unwrap();
        assert_eq!(audit["parser_version"], parsers::VERSION);
        if artifact.path.ends_with("History") {
            assert_eq!(audit["input_files"], 2);
            let manifest = fs::read_to_string(audit["input_manifest"].as_str().unwrap()).unwrap();
            assert!(manifest.contains("History-wal"));
        }
    }
    let overview = investigation::investigation_overview(case.path.clone()).unwrap();
    assert_eq!(overview.events, 8);
    assert!(overview.relationships >= 4);
    let db = investigation::database(&case.path).unwrap();
    let count = |sql| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(count("SELECT count(*) FROM events WHERE timestamp_utc IS NULL AND artifact_type='powershell_history'"),3);
    assert_eq!(count("SELECT count(*) FROM events WHERE timestamp_utc='2026-10-06 09:20:00.000000 UTC' AND artifact_type='scheduled_task'"),2);
    assert_eq!(count("SELECT count(*) FROM events WHERE timestamp_utc='1970-01-01 00:00:00.123456 UTC' AND event_type='browser_visit'"),2);
    assert_eq!(
        count("SELECT count(*) FROM relationships WHERE relation='logged_on'"),
        0
    );
    for term in [
        "notepad",
        "Get-Date",
        "sample.pdf.EXE",
        "second",
        "example.test/visit",
    ] {
        let rows = investigation::timeline_events(case.path.clone(), term.into(), 50).unwrap();
        assert_eq!(rows.len(), 1, "search {term}");
        let underlying = investigation::event_source_record(case.path.clone(), rows[0].id).unwrap();
        assert!(underlying.fields.contains_key("source_path"));
    }
    assert_eq!(
        count("SELECT count(*) FROM sqlite_master WHERE name='detection_leads'"),
        0
    );
    let rules = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("rules");
    detections::run_correlation_scan_at_root(&rules, &case.path).unwrap();
    assert_eq!(count("SELECT count(*) FROM detection_leads l JOIN detection_lead_events d ON d.lead_id=l.id WHERE rule_id LIKE 'VH-WIN-%'"),3);
    let report = reports::generate_html_report(case.path.clone(), vec![], vec![], None).unwrap();
    let html = fs::read_to_string(report).unwrap();
    for value in [
        "VH-WIN-001",
        "VH-WIN-002",
        "VH-WIN-003",
        "sample.pdf.EXE",
        "Morning",
        "Invoke-Expression",
    ] {
        assert!(html.contains(value), "missing {value}");
    }
    assert!(!html.contains("<demo>"));
    let restored = evidence::restore_evidence_blocking(case.path.clone())
        .unwrap()
        .unwrap();
    assert_eq!(restored.inventory.unwrap().artifacts.len(), 4);
    assert_eq!(jobs::list_parser_jobs(case.path).unwrap().len(), 4);
}

#[test]
fn registry_activity_and_usn_extents_are_inspectable_alongside_legacy_tables() {
    let tmp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        tmp.path().display().to_string(),
        "Sources".into(),
        "Analyst".into(),
    )
    .unwrap();
    let root = Path::new(&case.path);
    let db = paths::case_database(root).unwrap();
    let reg = root.join("PROCESSED/reg.db");
    Connection::open(&reg).unwrap().execute_batch(r"CREATE TABLE registry_values(Hive TEXT,KeyPath TEXT,ValueName TEXT);
        CREATE TABLE registry_activity(artifact TEXT,subject TEXT,program TEXT,filename TEXT,observed_utc TEXT);
        INSERT INTO registry_activity VALUES('bam','S-1-5-21','C:\Users\Public\example.exe','example.exe','2026-02-01 00:00:00 UTC');
        INSERT INTO registry_activity VALUES('userassist',NULL,'C:\Example\Launch.exe','Launch.exe',NULL)").unwrap();
    let usn = root.join("PROCESSED/usn.db");
    Connection::open(&usn).unwrap().execute_batch("CREATE TABLE journal_events(volume_letter TEXT,filename TEXT,timestamp TEXT,reason TEXT,usn INTEGER);
        CREATE TABLE journal_extents(stream_offset INTEGER,extent_number INTEGER,file_offset INTEGER,byte_length INTEGER,frn TEXT,reason TEXT);
        INSERT INTO journal_extents VALUES(0,1,4096,1024,'0x99','DATA_EXTEND')").unwrap();
    assert_eq!(normalize::normalize("registry", &reg, &db).unwrap(), 2);
    assert_eq!(normalize::normalize("usn", &usn, &db).unwrap(), 1);
    assert_eq!(normalize::normalize("usn", &usn, &db).unwrap(), 0);
    for (term, table) in [
        ("Launch.exe", "registry_activity"),
        ("DATA_EXTEND", "journal_extents"),
    ] {
        let rows = investigation::timeline_events(case.path.clone(), term.into(), 10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            investigation::event_source_record(case.path.clone(), rows[0].id)
                .unwrap()
                .table,
            table
        );
    }
}

#[test]
fn browser_recovery_preserves_host_profile_and_earlier_record_locations() {
    let tmp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        tmp.path().display().to_string(),
        "Browser recovery".into(),
        "Test".into(),
    )
    .unwrap();
    let input = tmp.path().join("capture");
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for base in [
        "PC/Live/Users/lee/AppData/Local/Google/Chrome/User Data/Default",
        "PC/ShadowCopies/older/Users/lee/AppData/Local/Google/Chrome/User Data/Default",
        "Linux/home/lee/.config/google-chrome/Default",
    ] {
        let profile = input.join(base);
        fs::create_dir_all(&profile).unwrap();
        Connection::open(profile.join("History"))
            .unwrap()
            .execute_batch(
                "CREATE TABLE visits(id INTEGER PRIMARY KEY,visit_time,url,from_visit,transition);
        CREATE TABLE urls(id INTEGER PRIMARY KEY,url,title);
        INSERT INTO urls VALUES(1,'https://example.test','Test');
        INSERT INTO visits VALUES(2,13300000000000000,1,0,1);",
            )
            .unwrap();
    }
    let profile = input.join("PC/Live/Users/lee/AppData/Local/Google/Chrome/User Data/Default");
    let db = Connection::open(profile.join("History")).unwrap();
    db.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
        INSERT INTO visits VALUES(3,13300000001000000,1,0,1);
        PRAGMA wal_checkpoint(TRUNCATE);
        DELETE FROM visits WHERE id=3;",
    )
    .unwrap();
    fs::create_dir_all(profile.join("Network")).unwrap();
    Connection::open(profile.join("Network/Cookies")).unwrap().execute_batch("CREATE TABLE cookies(host_key,creation_utc,value);INSERT INTO cookies VALUES('example.test',13300000000000000,'SENSITIVE_FIXTURE')").unwrap();
    let import =
        evidence::import_evidence_blocking(case.path.clone(), input.display().to_string()).unwrap();
    let inventory = evidence::inventory_evidence_blocking(import.path.clone()).unwrap();
    assert_eq!(inventory.artifacts.len(), 4);
    for item in inventory.artifacts {
        assert_eq!(item.parser, "browser-history");
        let job = jobs::run_parser_blocking(
            case.path.clone(),
            import.path.clone(),
            item.path,
            root.join("binaries/vamparser-x86_64-pc-windows-msvc.exe")
                .display()
                .to_string(),
            item.parser,
        )
        .unwrap();
        assert_eq!(job.status, "completed", "{}", job.stderr);
    }
    let case_db = investigation::database(&case.path).unwrap();
    let number = |sql| case_db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(number("SELECT count(*) FROM events"), 5);
    let earlier = number("SELECT event_id FROM web_activity WHERE kind='browser_recovered_visit'");
    let review = |id| {
        investigation::event_source_record(case.path.clone(), id)
            .unwrap()
            .review
            .unwrap()
    };
    assert_eq!(review(earlier).confidence, "Recovered");
    let past=number("SELECT event_id FROM web_activity a JOIN web_sources s ON s.id=a.source_id WHERE s.snapshot='older'");
    let past = review(past);
    assert_eq!(past.links.len(), 1);
    assert_eq!(past.links[0].role, "Matching current record");
    findings::create_finding(
        case.path.clone(),
        "Check earlier visit".into(),
        "Low".into(),
        "".into(),
        vec![earlier],
    )
    .unwrap();
    let html = fs::read_to_string(
        reports::generate_html_report(case.path.clone(), vec![], vec![], None).unwrap(),
    )
    .unwrap();
    assert!(html.contains("Database before WAL, visits.id=3"));
    assert!(html.contains("Matching copies</strong> 1"));
    assert!(!html.contains("SENSITIVE_FIXTURE"));
}

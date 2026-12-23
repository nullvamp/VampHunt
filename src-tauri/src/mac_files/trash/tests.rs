use super::*;
use crate::{cases, detections, evidence, investigation, jobs, reports};
use rusqlite::params;
use std::{fs, path::Path};

fn fixture() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE events(id INTEGER PRIMARY KEY,timestamp_utc TEXT,path TEXT,summary TEXT,user TEXT,process TEXT);
        CREATE TABLE mac_files(event_id INTEGER PRIMARY KEY,scope TEXT,account TEXT,kind TEXT,target TEXT,original TEXT,note TEXT,size INTEGER,file_id TEXT);
        CREATE TABLE mac_observations(event_id INTEGER,path TEXT,scope TEXT,kind TEXT,file_id TEXT,pid INTEGER,uid INTEGER,session INTEGER,
            outcome INTEGER,mask INTEGER,PRIMARY KEY(event_id,path)) WITHOUT ROWID;
        CREATE INDEX mac_path ON mac_observations(scope,path,kind);
        INSERT INTO mac_files VALUES(1,'A','dana','macos_files_putback','/Users/dana/.Trash/B','/Docs/A',NULL,NULL,NULL);
        INSERT INTO events VALUES
            (1,NULL,NULL,'Finder',NULL,NULL),
            (2,'2026-12-20 08:00:10.000000 UTC','/Docs/A','Rename',NULL,NULL),
            (3,'2026-12-20 08:00:20.000000 UTC','/Users/dana/.Trash/B','Unlink',NULL,NULL);
        INSERT INTO mac_observations VALUES
            (2,'Docs/A','A','macos_file_rename','9',1,501,6,0,8),
            (2,'Users/dana/.Trash/B','A','macos_file_rename','9',1,501,6,0,8),
            (3,'Users/dana/.Trash/B','A','macos_file_unlink','9',2,501,6,0,2);").unwrap();
    db
}

fn check(db: &Connection) -> Review {
    crate::mac_files::review(db, 1).unwrap().unwrap()
}

#[test]
fn conflicts_never_supply_an_exact_time() {
    for change in [
      "UPDATE mac_observations SET scope='B'",
      "UPDATE mac_observations SET file_id='41' WHERE event_id=3",
      "UPDATE mac_observations SET file_id='0'",
      "UPDATE mac_observations SET file_id='18446744073709551615'",
      "UPDATE events SET timestamp_utc=NULL WHERE id=2",
      "UPDATE events SET timestamp_utc='2026-12-20 08:00:01.000000 UTC' WHERE id=3",
      "UPDATE events SET timestamp_utc='2026-12-20 08:00:10.000000 UTC' WHERE id=3",
      "UPDATE mac_observations SET outcome=NULL",
      "UPDATE mac_observations SET outcome=1",
      "UPDATE mac_files SET original='/Docs/a'",
      "UPDATE mac_files SET target='/Users/dana/.Trash/../B'",
      "UPDATE mac_files SET target='/Users/other/.Trash/B'",
      "UPDATE mac_files SET note='Inherited from parent'",
      "UPDATE mac_files SET kind='macos_files_trash'",
      "DELETE FROM mac_observations WHERE event_id=2 AND path='Docs/A'",
      "INSERT INTO events SELECT 4,timestamp_utc,path,summary,user,process FROM events WHERE id=2;
       INSERT INTO mac_observations SELECT 4,path,scope,kind,file_id,pid,uid,session,outcome,mask FROM mac_observations WHERE event_id=2",
    ] {
        let db=fixture();
        db.execute_batch(change).unwrap();
        let c=check(&db);
        assert!(c.activity.iter().all(|a|a.confidence=="Unknown"),"{change} {:?}",c.activity);
    }
}

#[test]
fn arrival_order_rechecks_earlier_matches_and_separates_other_accounts() {
    let db = fixture();
    db.execute_batch("UPDATE mac_observations SET outcome=1 WHERE event_id=3")
        .unwrap();
    assert_eq!(check(&db).activity[0].confidence, "Confirmed");
    assert_eq!(check(&db).activity[1].confidence, "Unknown");
    db.execute_batch(
        "UPDATE mac_observations SET outcome=0;
        UPDATE events SET path='/Users/dana/.Trash/B' WHERE id=3;
        UPDATE mac_observations SET kind='macos_file_rename' WHERE event_id=3;
        INSERT INTO mac_observations VALUES(3,'Docs/A','A','macos_file_rename','9',1,501,6,0,8);",
    )
    .unwrap();
    assert_eq!(check(&db).activity[1].label, RESTORE);
    db.execute_batch(
        "UPDATE mac_observations SET path='Docs/C' WHERE event_id=3 AND path='Docs/A'",
    )
    .unwrap();
    assert_eq!(check(&db).activity[1].label, OUT);
    db.execute_batch("UPDATE mac_observations SET file_id='20' WHERE event_id=3")
        .unwrap();
    assert!(check(&db)
        .activity
        .iter()
        .all(|a| a.confidence == "Unknown"));
}

#[test]
fn spotlight_requires_the_same_id_and_path_and_never_uses_the_index_date() {
    let db = fixture();
    db.execute_batch(
        "UPDATE mac_files SET kind='macos_files_index',target='/Docs/A',original=NULL,file_id='9'",
    )
    .unwrap();
    let c = check(&db);
    assert_eq!(c.activity[0].label, MOVE);
    assert_eq!(c.activity[1].label, REMOVE);
    assert_eq!(c.links.len(), 2);
    for id in ["0", "10", "18446744073709551615"] {
        db.execute("UPDATE mac_files SET file_id=?", [id]).unwrap();
        assert!(check(&db).activity.is_empty());
    }
    db.execute_batch(
        "DELETE FROM mac_observations WHERE event_id=2;
        UPDATE mac_observations SET path='Docs/A' WHERE event_id=3;
        UPDATE events SET path='/Docs/A' WHERE id=3;
        UPDATE mac_files SET file_id='9';",
    )
    .unwrap();
    let c = check(&db);
    assert_eq!(c.activity.len(), 1);
    assert_eq!(c.activity[0].label, "Indexed path removed");
    db.execute_batch("UPDATE mac_observations SET outcome=1")
        .unwrap();
    assert!(check(&db).activity.is_empty());
}

#[test]
fn contradicting_clock_or_captured_file_prevents_a_false_confirmation() {
    let db = fixture();
    db.execute_batch("UPDATE mac_files SET kind='macos_files_index',target='/Docs/A',original=NULL,file_id='9';
        INSERT INTO mac_files VALUES(4,'A','dana','macos_files_trash','/Users/dana/.Trash/B','/Docs/A',NULL,6,NULL);").unwrap();
    assert!(check(&db)
        .activity
        .iter()
        .all(|a| a.confidence == "Unknown"));
    db.execute_batch("DELETE FROM mac_observations WHERE event_id=3;
        CREATE TABLE mac_trash_windows(event_id,first_utc,last_utc,digest,manifest,previous,current);
        INSERT INTO mac_trash_windows VALUES(4,'2026-12-20 03:00:00 UTC','2026-12-20 04:00:00 UTC','hash','audit','old','new');").unwrap();
    let view = || crate::mac_files::review(&db, 4).unwrap().unwrap();
    assert_eq!(view().activity[0].confidence, "Unknown");
    db.execute_batch("UPDATE mac_trash_windows SET last_utc='2026-12-20 09:00:00 UTC'")
        .unwrap();
    assert_eq!(view().activity[0].confidence, "Confirmed");
}

#[test]
fn uncertain_snapshot_names_are_skipped() {
    for name in [
        "com.apple.TimeMachine.2026-12-20-080000.local",
        "2026-12-20T08-00-00",
        "20260230T120000Z",
        "yesterday",
    ] {
        assert!(super::snapshots::split(&format!("/Mac/Snapshots/{name}/Users/dana")).is_none());
    }
}

#[test]
#[ignore = "Requires the generated VAMPHUNT_MAC_TRASH_SAMPLE collection"]
fn mac_trash_workflow() {
    let temp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        temp.path().display().to_string(),
        "Mac Trash".into(),
        "Test".into(),
    )
    .unwrap();
    let source = std::env::var("VAMPHUNT_MAC_TRASH_SAMPLE").unwrap();
    let import = evidence::import_evidence_blocking(case.path.clone(), source).unwrap();
    let mut inv = evidence::inventory_evidence_blocking(import.path.clone()).unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let exe = root.join("binaries/vamparser-x86_64-pc-windows-msvc.exe");
    inv.artifacts.sort_by_key(|a| a.parser != "macos-files");
    for a in &inv.artifacts {
        let job = jobs::run_parser_blocking(
            case.path.clone(),
            import.path.clone(),
            a.path.clone(),
            exe.display().to_string(),
            a.parser.clone(),
        )
        .unwrap();
        assert_eq!(
            job.status,
            "completed",
            "{} {} {}",
            a.path,
            job.stderr,
            fs::read_to_string(job.audit).unwrap()
        );
    }
    let case = cases::open_case(case.path.clone()).unwrap();
    let db = investigation::database(&case.path).unwrap();
    let view = |folder: &str, name: &str| {
        let scope = crate::paths::display(&Path::new(&import.path).join(folder))
            .trim_end_matches('\\')
            .replace('/', "\\");
        let id: i64 = db
            .query_row(
                "SELECT event_id FROM mac_files WHERE scope=? AND target=?",
                params![scope, format!("/Users/dana/.Trash/{name}")],
                |r| r.get(0),
            )
            .unwrap();
        investigation::event_source_record(case.path.clone(), id)
            .unwrap()
            .review
            .unwrap()
    };
    let c = view("", "Old.pdf");
    assert_eq!(
        c.activity[0].time, "2026-12-20 08:00:10.375000 UTC",
        "{:?}",
        c.details
    );
    assert_eq!(c.activity[1].time, "2026-12-20 08:00:20.375000 UTC");
    assert_eq!(c.activity[1].label, REMOVE);
    assert_eq!(c.links.len(), 4);
    for l in c.links {
        assert!(!l.summary.contains("failed"));
        let linked = investigation::event_source_record(case.path.clone(), l.event_id).unwrap();
        assert!(linked.fields.contains_key("source_locator"));
    }
    let c = view("", "Brief 2.pdf");
    assert_eq!(c.activity[0].confidence, "Confirmed");
    assert_eq!(c.activity[1].confidence, "Unknown");
    assert_eq!(view("Restore", "Old.pdf").activity[1].label, RESTORE);
    let c = view("Bracket", "Old.pdf");
    assert_eq!(c.activity[0].confidence, "Estimated", "{:?}", c.details);
    assert_eq!(
        c.activity[0].time,
        "2026-12-20 08:00:05.375000 UTC to 2026-12-20 08:00:55.375000 UTC"
    );
    for (machine, status) in [
        ("Studio", "Estimated"),
        ("Multiple", "Unknown"),
        ("Different", "Unknown"),
    ] {
        let c = view(
            &format!("{machine}/Snapshots/20261220T090000Z"),
            "Brief 2.pdf",
        );
        assert_eq!(
            c.activity[0].confidence, status,
            "{machine} {:?}",
            c.details
        );
    }
    let count = |sql: &str| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(count("SELECT count(*) FROM mac_files WHERE kind IN ('macos_files_trash','macos_files_putback') AND stamp IS NOT NULL"),0);
    assert_eq!(count("SELECT count(*) FROM mac_trash_windows"), 1);
    assert_eq!(
        count("SELECT count(*) FROM sqlite_master WHERE name='detection_leads'"),
        0
    );
    for n in [3, 0] {
        assert_eq!(
            detections::run_correlation_scan_at_root(
                &root.parent().unwrap().join("rules"),
                &case.path
            )
            .unwrap(),
            n
        );
    }
    let html = fs::read_to_string(
        reports::generate_html_report(case.path.clone(), vec![], vec![], None).unwrap(),
    )
    .unwrap();
    for s in [
        "Trash operations in the audit trail",
        "Audit-only.pdf",
        "Audit move into Trash",
        "Removed from Trash",
        "Returned to original path",
        "Estimated",
        "08:00:10.375000 UTC",
        "08:00:55 UTC",
        "Matching content in dated exports",
        "VH-MAC-020",
    ] {
        assert!(html.contains(s), "Missing {s}");
    }
    assert!(!html.contains("EXCLUDED_"));
    println!(
        "{} jobs, {} events",
        inv.artifacts.len(),
        count("SELECT count(*) FROM events")
    );
    if let Ok(p) = std::env::var("VAMPHUNT_MAC_TRASH_REPORT") {
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(p)
            .map(|mut f| std::io::Write::write_all(&mut f, html.as_bytes()).unwrap())
            .unwrap();
    }
}

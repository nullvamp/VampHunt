use super::*;
use std::{fs, path::Path};

#[test]
fn mac_accounts_and_memberships_stay_in_their_own_collection() {
    let temp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        temp.path().display().to_string(),
        "Mac review".into(),
        "Test".into(),
    )
    .unwrap();
    let dir = Path::new(&case.path).join("EVIDENCE");
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let exe = root.join("binaries/vamparser-x86_64-pc-windows-msvc.exe");
    let store = |file: &str, xml: &str| {
        let path = dir.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            path,
            format!("<plist version=\"1.0\"><dict>{xml}</dict></plist>"),
        )
        .unwrap();
    };
    for mac in ["MacA", "MacB"] {
        store(&format!("{mac}/System/Volumes/Data/private/var/db/dslocal/nodes/Default/users/support.plist"),
            "<key>uid</key><array><string>501</string></array><key>name</key><array><string>support</string></array><key>generateduid</key><string>12345678-1111-2222-3333-444455556666</string><key>IsHidden</key><array><string>1</string></array>");
    }
    store("MacA/private/var/db/dslocal/nodes/Default/groups/admin.plist",
        "<key>name</key><string>admin</string><key>gid</key><integer>80</integer><key>users</key><array><string>support</string></array><key>groupmembers</key><array><string>12345678-1111-2222-3333-444455556666</string></array>");
    store("MacA/Library/Preferences/SystemConfiguration/preferences.plist",
        "<key>System</key><dict><key>Network</key><dict><key>HostNames</key><dict><key>LocalHostName</key><string>lab-mac</string></dict></dict></dict>");
    store("MacA/System/Library/CoreServices/SystemVersion.plist","<key>ProductName</key><string>macOS</string><key>ProductVersion</key><string>15.2</string>");
    store(
        "MacA/unrelated/preferences.plist",
        "<key>name</key><string>not evidence</string>",
    );
    let mut inv = evidence::inventory_evidence_blocking(dir.display().to_string()).unwrap();
    assert_eq!(inv.profile.system, platform::System::MacOS);
    assert_eq!(inv.artifacts.len(), 5);
    inv.artifacts.sort_by_key(|f| {
        (
            !f.path.contains("groups"),
            f.path.contains("SystemConfiguration"),
        )
    });
    for file in inv.artifacts {
        let job = jobs::run_parser_blocking(
            case.path.clone(),
            dir.display().to_string(),
            file.path,
            exe.display().to_string(),
            file.parser,
        )
        .unwrap();
        assert_eq!(job.status, "completed", "{}", job.stderr);
        assert!(job.normalized > 0);
    }
    let db = investigation::database(&case.path).unwrap();
    let count = |sql: &str| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(count("SELECT count(*) FROM events WHERE host='lab-mac'"), 6);
    assert_eq!(count("SELECT count(*) FROM events WHERE host IS NULL"), 1);
    assert_eq!(
        count(
            "SELECT count(*) FROM events WHERE user='support' AND event_type='macos_group_member'"
        ),
        2
    );
    assert_eq!(
        count("SELECT count(*) FROM relationships WHERE relation='lists member'"),
        2
    );
    let records =
        investigation::timeline_events(case.path.clone(), "macos_account".into(), 100).unwrap();
    let record = investigation::event_source_record(case.path.clone(), records[0].id).unwrap();
    assert_eq!(record.fields["uid"], 501);
    let rules = root.parent().unwrap().join("rules");
    for expected in [1, 0] {
        assert_eq!(
            detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
            expected
        );
    }
    assert_eq!(count("SELECT count(*) FROM detection_lead_events l JOIN events e ON e.id=l.event_id WHERE e.host='lab-mac'"),3);
    let html =
        fs::read_to_string(reports::generate_html_report(case.path, vec![], vec![], None).unwrap())
            .unwrap();
    for text in [
        "macOS evidence",
        "lab-mac",
        "macOS 15.2",
        "VH-MAC-002",
        "Short name and directory UUID",
    ] {
        assert!(html.contains(text), "Missing {text}");
    }
}

#[test]
fn macos_audit_rotations_and_conflicting_local_ids() {
    let tmp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        tmp.path().display().to_string(),
        "Audit review".into(),
        "Demo".into(),
    )
    .unwrap();
    let dir = Path::new(&case.path).join("EVIDENCE");
    let bin =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("binaries/vamparser-x86_64-pc-windows-msvc.exe");
    let audit = dir.join("private/var/audit");
    let users = dir.join("private/var/db/dslocal/nodes/Default/users");
    fs::create_dir_all(&audit).unwrap();
    fs::create_dir_all(&users).unwrap();
    let mut b = vec![0x14, 0, 0, 0, 68, 11, 0xaf, 0xdd, 0, 0];
    b.extend(1700000000u32.to_be_bytes());
    b.extend(321u32.to_be_bytes());
    b.push(0x24);
    b.extend(501u32.to_be_bytes());
    b.extend([0; 32]);
    b.extend([0x27, 0, 0, 0, 0, 0, 0x13, 0xb1, 0x05, 0, 0, 0, 68]);
    for file in [
        "20241122001000.crash_recovery",
        "20241122002000.not_terminated",
    ] {
        fs::write(audit.join(file), &b).unwrap();
    }
    let parse = |path: &Path, parser: &str| {
        let job = jobs::run_parser_blocking(
            case.path.clone(),
            dir.display().to_string(),
            path.display().to_string(),
            bin.display().to_string(),
            parser.into(),
        )
        .unwrap();
        assert_eq!(job.status, "completed", "{}", job.stderr);
    };
    let inv = evidence::inventory_evidence_blocking(dir.display().to_string()).unwrap();
    assert_eq!(inv.artifacts.len(), 2);
    for file in inv.artifacts {
        parse(Path::new(&file.path), &file.parser)
    }
    let db = investigation::database(&case.path).unwrap();
    let count = |sql: &str| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(
        count("SELECT event_count FROM relationships WHERE relation='window login'"),
        2
    );
    for (user, expected) in [("user1", 2), ("user2", 0)] {
        let path = users.join(format!("{user}.plist"));
        fs::write(&path,format!("<plist version=\"1.0\"><dict><key>name</key><string>{user}</string><key>uid</key><integer>501</integer></dict></plist>")).unwrap();
        parse(&path, "macos-accounts");
        assert_eq!(count("SELECT count(*) FROM events WHERE user='user1' AND event_type='macos_window_login'"),expected);
        assert_eq!(
            count("SELECT event_count FROM entities WHERE entity_type='user' AND value='user1'"),
            expected + 1
        );
    }
    assert_eq!(
        count("SELECT count(*) FROM events WHERE user IS NULL AND event_type='macos_window_login'"),
        2
    );
}

#[test]
fn directory_import_keeps_journal_layout_and_source_links() {
    let tmp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        tmp.path().display().to_string(),
        "Mac journal".into(),
        "Test".into(),
    )
    .unwrap();
    let folder = tmp.path().join(".fseventsd");
    fs::create_dir(&folder).unwrap();
    let mut b = b"3SLD\0\0\0\0\0\0\0\0".to_vec();
    for (index, path) in [
        "Users/dana/.ssh/authorized_keys",
        "private/etc/sudoers.d/team",
        "private/etc/sudoers.backup",
        "private/etc/sudoers.d/old/example",
        "private/etc/sudoers",
    ]
    .iter()
    .enumerate()
    {
        b.extend(path.as_bytes());
        b.push(0);
        b.extend((402 + index as u64).to_le_bytes());
        b.extend(
            if index == 4 {
                0x01000080u32
            } else {
                0x00800010
            }
            .to_le_bytes(),
        );
        b.extend(3u64.to_le_bytes());
        b.extend(0i32.to_le_bytes());
    }
    let n = b.len() as u32;
    b[8..12].copy_from_slice(&n.to_le_bytes());
    fs::write(folder.join("00000000000000fa"), b).unwrap();
    fs::write(
        folder.join("00000000000000fb"),
        b"3SLD\0\0\0\0\xff\xff\xff\xff",
    )
    .unwrap();
    fs::write(folder.join("fseventsd-uuid"), b"extra").unwrap();
    let import =
        evidence::import_evidence_blocking(case.path.clone(), folder.display().to_string())
            .unwrap();
    let inv = evidence::inventory_evidence_blocking(import.path.clone()).unwrap();
    assert_eq!(inv.profile.system, platform::System::MacOS);
    assert_eq!(inv.artifacts.len(), 1);
    assert!(inv.artifacts[0].path.ends_with(".fseventsd"));
    evidence::save_inventory(&case.path, &import.path, &inv).unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let job = jobs::run_parser_blocking(
        case.path.clone(),
        import.path,
        inv.artifacts[0].path.clone(),
        root.join("binaries/vamparser-x86_64-pc-windows-msvc.exe")
            .display()
            .to_string(),
        "macos-fsevents".into(),
    )
    .unwrap();
    assert_eq!(job.status, "completed", "{}", job.stderr);
    assert_eq!(job.normalized, 5);
    let audit: serde_json::Value = serde_json::from_slice(&fs::read(&job.audit).unwrap()).unwrap();
    assert_eq!(audit["input_files"], 2);
    let db = investigation::database(&case.path).unwrap();
    let count = |sql: &str| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(count("SELECT count(*) FROM events WHERE timestamp_utc IS NULL AND user IS NULL AND process IS NULL"),5);
    assert_eq!(count("SELECT sum(warnings) FROM mac_activity_coverage"), 1);
    let records =
        investigation::timeline_events(case.path.clone(), "authorized_keys".into(), 5).unwrap();
    let record = investigation::event_source_record(case.path.clone(), records[0].id).unwrap();
    assert_eq!(record.fields["file_id"], "3");
    assert_eq!(record.fields["event_id"], "402");
    let rules = root.parent().unwrap().join("rules");
    for expected in [2, 0] {
        assert_eq!(
            detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
            expected
        )
    }
    assert_eq!(count("SELECT count(*) FROM detection_lead_events"), 2);
    let html =
        fs::read_to_string(reports::generate_html_report(case.path, vec![], vec![], None).unwrap())
            .unwrap();
    for text in [
        "Mac filesystem activity",
        "VH-MAC-003",
        "VH-MAC-004",
        "Invalid FSEvents block length",
        "authorized_keys",
    ] {
        assert!(html.contains(text), "Missing {text}");
    }
}

#[test]
fn direct_archive_import_groups_traces_only_with_its_own_clocks() {
    let tmp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        tmp.path().display().to_string(),
        "Mac logs".into(),
        "Test".into(),
    )
    .unwrap();
    let folder = tmp.path().join("Laptop.logarchive");
    for dir in ["Special", "Persist", "timesync", "dsc", "EF"] {
        fs::create_dir_all(folder.join(dir)).unwrap()
    }
    for file in ["Special/001.tracev3", "Persist/002.tracev3"] {
        fs::write(folder.join(file), b"\x00\x10\x00\x00").unwrap()
    }
    let import =
        evidence::import_evidence_blocking(case.path.clone(), folder.display().to_string())
            .unwrap();
    let inv = evidence::inventory_evidence_blocking(import.path).unwrap();
    assert_eq!(inv.artifacts.len(), 1);
    let base = Path::new(&inv.artifacts[0].path);
    assert!(base.ends_with("Laptop.logarchive"));
    for file in [
        "Special/001.tracev3",
        "timesync/abcd.timesync",
        "dsc/11111111111111111111111111111111",
        "EF/123456789012345678901234567890",
    ] {
        assert!(evidence::mac_activity_input(
            base,
            &base.join(file),
            "macos-unified"
        ));
    }
    for file in [
        "other.logarchive/Persist/a.tracev3",
        "timesync/unsupported",
        "EF/other",
        "notes.txt",
    ] {
        assert!(!evidence::mac_activity_input(
            base,
            &base.join(file),
            "macos-unified"
        ));
    }
    assert!(!evidence::mac_activity_input(
        base,
        &folder.join("Special/001.tracev3"),
        "macos-unified"
    ));
}

#[test]
fn imported_audit_and_metadata_support_only_the_matching_change() {
    let temp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        temp.path().display().to_string(),
        "Review".into(),
        "Lab".into(),
    )
    .unwrap();
    let root = temp.path().join("ReviewSource");
    let path = "Users/dana/.ssh/authorized_keys";
    for folder in ["Users/dana/.ssh", "private/var/audit", ".fseventsd"] {
        fs::create_dir_all(root.join(folder)).unwrap()
    }
    fs::write(root.join(path), "Training file").unwrap();
    let mut change = b"3SLD\0\0\0\0\0\0\0\0".to_vec();
    change.extend(path.as_bytes());
    change.push(0);
    change.extend(555u64.to_le_bytes());
    change.extend(0x00800010u32.to_le_bytes());
    change.extend(26002u64.to_le_bytes());
    change.extend([0; 4]);
    let length = change.len() as u32;
    change[8..12].copy_from_slice(&length.to_le_bytes());
    fs::write(root.join(".fseventsd/000000000000022b"), change).unwrap();
    let record = |status: u8| {
        let mut r = vec![0x14, 0, 0, 0, 0, 11, 0, 78, 0, 0];
        r.extend(1797753601u32.to_be_bytes());
        r.extend(375u32.to_be_bytes());
        r.push(0x24);
        for n in [501u32, 501, 20, 501, 20, 1215, 40, 0, 0] {
            r.extend(n.to_be_bytes())
        }
        r.push(0x23);
        r.extend((path.len() as u16 + 2).to_be_bytes());
        r.push(b'/');
        r.extend(path.as_bytes());
        r.extend([0, 0x3e]);
        r.extend([0; 16]);
        r.extend(26002u64.to_be_bytes());
        r.extend([0; 4]);
        r.extend([0x27, status, 0, 0, 0, 0, 0x13, 0xb1, 5]);
        let n = (r.len() + 4) as u32;
        r.extend(n.to_be_bytes());
        r[1..5].copy_from_slice(&n.to_be_bytes());
        r
    };
    fs::write(
        root.join("private/var/audit/20261220070000.20261220090000"),
        [record(1), record(0)].concat(),
    )
    .unwrap();
    let import =
        evidence::import_evidence_blocking(case.path.clone(), root.display().to_string()).unwrap();
    let mut inv = evidence::inventory_evidence_blocking(import.path.clone()).unwrap();
    inv.artifacts.sort_by_key(|a| a.parser != "macos-logins");
    let exe =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("binaries/vamparser-x86_64-pc-windows-msvc.exe");
    for a in inv
        .artifacts
        .into_iter()
        .filter(|a| a.parser.starts_with("macos-"))
    {
        let j = jobs::run_parser_blocking(
            case.path.clone(),
            import.path.clone(),
            a.path,
            exe.display().to_string(),
            a.parser,
        )
        .unwrap();
        assert_eq!(j.status, "completed", "{}", j.stderr)
    }
    let db = investigation::database(&case.path).unwrap();
    let id: i64 = db
        .query_row(
            "select id from events where event_type='macos_fsevent'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let c = investigation::event_source_record(case.path.clone(), id)
        .unwrap()
        .review
        .unwrap();
    assert_eq!(c.confidence, "Corroborated");
    assert!(c.details[0].contains("Collected file modified"));
    assert_eq!(c.links.len(), 1);
    assert!(c.links[0].summary.contains("succeeded"));
    let rules = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("rules");
    for n in [1, 0] {
        assert_eq!(
            detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
            n
        )
    }
    assert_eq!(
        db.query_row("SELECT count(*) FROM detection_lead_events", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        2
    );
    let html =
        fs::read_to_string(reports::generate_html_report(case.path, vec![], vec![], None).unwrap())
            .unwrap();
    assert!(
        html.contains("Mac evidence checks")
            && html.contains("Corroborated")
            && html.contains("PID 1215")
    );
}

#[test]
fn mac_startup_links_are_scoped_and_do_not_infer_a_launch() {
    let tmp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        tmp.path().display().to_string(),
        "Mac startup".into(),
        "Demo".into(),
    )
    .unwrap();
    let source = tmp.path().join("collected");
    let store = |file: &str, xml: &str| {
        let path = source.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            path,
            format!("<plist version=\"1.0\"><dict>{xml}</dict></plist>"),
        )
        .unwrap();
    };
    let job = "Users/dana/Library/LaunchAgents/job.plist";
    for name in ["Mac1", "Mac2"] {
        store(&format!("{name}/{job}"),"<key>Label</key><string>Demo &lt;job&gt;</string><key>ProgramArguments</key><array><string>/Users/dana/Downloads/Training</string><string>PRIVATE_DEMO_FIELD</string></array><key>RunAtLoad</key><true/>");
        store(&format!("{name}/private/var/db/dslocal/nodes/Default/users/dana.plist"),"<key>name</key><string>dana</string><key>uid</key><string>501</string><key>generateduid</key><string>12345678-1111-2222-3333-444455556666</string>");
    }
    store("Mac1/Library/LaunchDaemons/demo.plist","<key>Label</key><string>Demo &lt;job&gt;</string><key>Program</key><string>/usr/bin/true</string>");
    store(
        "Mac1/private/var/db/com.apple.xpc.launchd/disabled.501.plist",
        "<key>Demo &lt;job&gt;</key><true/>",
    );
    store("Mac1/private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v9.btm",
        "<key>store</key><dict><key>itemsByUserIdentifier</key><dict><key>12345678-1111-2222-3333-444455556666</key><array><dict><key>name</key><string>Training</string><key>type</key><integer>8</integer><key>disposition</key><integer>3</integer><key>executablePath</key><string>/Users/dana/Downloads/Training</string><key>url</key><string>file:///Users/dana/Library/LaunchAgents/job.plist</string></dict></array></dict></dict>");
    store("Mac1/Users/dana/Library/Preferences/com.apple.loginitems.plist","<key>SessionItems</key><dict><key>CustomListItems</key><array><dict><key>Path</key><string>/tmp/Example.app</string></dict></array></dict>");
    store("Mac1/Library/Preferences/com.apple.loginwindow.plist","<key>LoginHook</key><string>/opt/admin</string><key>lastUserName</key><string>dana</string>");
    fs::write(
        source.join("Mac1/Users/dana/Library/LaunchAgents/broken.plist"),
        b"bplist00",
    )
    .unwrap();
    let mut data = b"1SLD\0\0\0\0\0\0\0\0".to_vec();
    data.extend(job.as_bytes());
    data.push(0);
    data.extend(200u64.to_le_bytes());
    data.extend(1u32.to_le_bytes());
    let size = data.len() as u32;
    data[8..12].copy_from_slice(&size.to_le_bytes());
    fs::create_dir_all(source.join("Mac1/.fseventsd")).unwrap();
    fs::write(source.join("Mac1/.fseventsd/00000000000000fa"), data).unwrap();
    let import =
        evidence::import_evidence_blocking(case.path.clone(), source.display().to_string())
            .unwrap();
    let mut inv = evidence::inventory_evidence_blocking(import.path.clone()).unwrap();
    assert_eq!(inv.profile.system, platform::System::MacOS);
    assert_eq!(
        inv.artifacts.len(),
        10,
        "{:?}",
        inv.artifacts.iter().map(|a| &a.path).collect::<Vec<_>>()
    );
    inv.artifacts.sort_by_key(|a| a.parser == "macos-accounts");
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for f in inv.artifacts {
        let grouped = f.path.contains("Mac1") && f.path.ends_with("LaunchAgents");
        let res = jobs::run_parser_blocking(
            case.path.clone(),
            import.path.clone(),
            f.path,
            root.join("binaries/vamparser-x86_64-pc-windows-msvc.exe")
                .display()
                .to_string(),
            f.parser,
        )
        .unwrap();
        assert_eq!(res.status, "completed", "{}", res.stderr);
        if grouped {
            let audit: serde_json::Value =
                serde_json::from_slice(&fs::read(&res.audit).unwrap()).unwrap();
            assert_eq!(audit["input_files"], 2);
            assert!(res.stderr.contains("broken.plist"));
        }
    }
    let db = investigation::database(&case.path).unwrap();
    let count = |q: &str| db.query_row(q, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(count("SELECT count(*) FROM events WHERE parser='macos-startup' AND (process IS NOT NULL OR timestamp_utc IS NOT NULL)"),0);
    assert_eq!(
        count(
            "SELECT count(*) FROM events WHERE event_type='macos_background_agent' AND user='dana'"
        ),
        1
    );
    assert_eq!(
        count("SELECT count(*) FROM relationships WHERE relation='configured target'"),
        5
    );
    let a=count("SELECT event_id FROM mac_startup_index WHERE kind='macos_launch_agent' AND scope LIKE '%Mac1'");
    let b=count("SELECT event_id FROM mac_startup_index WHERE kind='macos_launch_agent' AND scope LIKE '%Mac2'");
    let review = |id| {
        investigation::event_source_record(case.path.clone(), id)
            .unwrap()
            .review
            .unwrap()
    };
    let first = review(a);
    assert_eq!(first.confidence, "Configuration only");
    assert_eq!(
        first.links.len(),
        3,
        "{:?}",
        first.links.iter().map(|l| &l.role).collect::<Vec<_>>()
    );
    assert!(review(b).links.is_empty());
    assert!(review(count(
        "SELECT event_id FROM mac_startup_index WHERE kind='macos_launch_daemon'"
    ))
    .links
    .is_empty());
    let rules = root.parent().unwrap().join("rules");
    for expected in [4, 0] {
        assert_eq!(
            detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
            expected
        )
    }
    assert_eq!(count("SELECT count(*) FROM detection_lead_events"), 7);
    let html = fs::read_to_string(
        reports::generate_html_report(case.path.clone(), vec![], vec![], None).unwrap(),
    )
    .unwrap();
    for text in [
        "VH-MAC-005",
        "VH-MAC-006",
        "VH-MAC-007",
        "Mac startup and login items",
        "Matching background task",
        "Configuration path in FSEvents",
        "Disabling override",
        "Demo &lt;job&gt;",
        "Unreadable startup files",
    ] {
        assert!(html.contains(text), "Missing {text}");
    }
    assert!(!html.contains("PRIVATE_DEMO_FIELD"));
    // Add a synthetic Unified Log event to the temporary test case only.
    let writer = rusqlite::Connection::open(db.path().unwrap()).unwrap();
    writer.execute("INSERT INTO events(artifact_type,event_type,user,process,summary,parser,source_database,source_table,source_row_id)
        VALUES ('macos_unified','macos_unified_log','dana','/Users/dana/Downloads/Training','Training','macos-unified','synthetic','macos_activity','1')",[]).unwrap();
    let log = writer.last_insert_rowid();
    writer.execute("INSERT INTO macos_index(event_id,kind,scope) SELECT ?1,'macos_unified_log',scope FROM macos_index WHERE event_id=?2",[log,a]).unwrap();
    assert_eq!(review(b).confidence, "Configuration only");
    assert_eq!(review(a).confidence, "Corroborated");
    writer
        .execute("UPDATE events SET user='other' WHERE id=?", [log])
        .unwrap();
    assert_eq!(review(a).confidence, "Configuration only");
}

#[test]
fn mac_startup_direct_import_keeps_the_user_and_job_folder() {
    let temp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        temp.path().display().to_string(),
        "Single file".into(),
        "Demo".into(),
    )
    .unwrap();
    let dir = temp.path().join("Users/dana/Library/LaunchAgents");
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("sample.plist");
    fs::write(&file,b"<plist version=\"1.0\"><dict><key>Label</key><string>job</string><key>Program</key><string>/opt/demo</string></dict></plist>").unwrap();
    for src in [dir, file] {
        let import =
            evidence::import_evidence_blocking(case.path.clone(), src.display().to_string())
                .unwrap();
        let expected = Path::new(&import.path).join("Users/dana/Library/LaunchAgents");
        assert!(expected.join("sample.plist").is_file());
        let inv = evidence::inventory_evidence_blocking(import.path).unwrap();
        assert_eq!(inv.artifacts.len(), 1);
        assert_eq!(inv.artifacts[0].parser, "macos-startup");
        assert_eq!(
            Path::new(&inv.artifacts[0].path).canonicalize().unwrap(),
            expected.canonicalize().unwrap()
        );
    }
}

#[test]
fn mac_web_matches_are_unique_scoped_and_do_not_prove_execution() {
    let temp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        temp.path().display().to_string(),
        "Mac web".into(),
        "Demo".into(),
    )
    .unwrap();
    let source = temp.path().join("collection");
    let store = |file: &str, sql: &str| {
        let f = source.join(file);
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        rusqlite::Connection::open(f)
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    };
    let chrome = "Mac/Users/dana/Library/Application Support/Google/Chrome/Profile 2/History";
    store(chrome,"CREATE TABLE visits(id,url,visit_time,from_visit,transition);
    CREATE TABLE urls(id,url,title);
    CREATE TABLE downloads(id,start_time,end_time,target_path,received_bytes,total_bytes,state,opened);
    CREATE TABLE downloads_url_chains(id,chain_index,url);
    INSERT INTO visits VALUES(1,1,12622780800000000,0,1);
    INSERT INTO urls VALUES(1,'https://example.test/','Example');
    INSERT INTO downloads VALUES(1,12622780800000000,12622780802000000,'/Users/dana/Downloads/Invoice.pdf.app',100,100,1,1),
    (2,12622780800000000,12622780802000000,'/tmp/a.txt',100,100,1,1),
    (3,12622780800000000,12622780802000000,'/tmp/b.txt',100,100,1,1);
    INSERT INTO downloads_url_chains VALUES(1,1,'https://files.test/x'),(1,0,'https://redirect.test/x'),(2,0,'https://example.test/repeated'),(3,0,'https://example.test/repeated');");
    for user in ["Mac/Users/dana", "Mac/Users/mike", "Other/Users/dana"] {
        store(&format!("{user}/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"),
    "CREATE TABLE LSQuarantineEvent(LSQuarantineTimeStamp,LSQuarantineDataURLString,LSQuarantineAgentName);
    INSERT INTO LSQuarantineEvent VALUES(3,'https://redirect.test/x','Chrome'),(3,'https://example.test/repeated','Chrome'),(900,'https://redirect.test/x','Chrome');");
    }
    store(
        "Mac/Users/dana/Library/Application Support/Knowledge/knowledgeC.db",
        "CREATE TABLE ZOBJECT(Z_PK,ZSTREAMNAME,ZSTARTDATE,ZENDDATE,ZVALUESTRING,ZSOURCE);
 CREATE TABLE ZSOURCE(Z_PK,ZDEVICEID);
 INSERT INTO ZSOURCE VALUES(2,'remote-device');
 INSERT INTO ZOBJECT VALUES(5,'/app/usage',7,9,'sample.<app>',2),(6,'/unrelated',7,10,'ignore',2);",
    );
    let f = source.join("Mac/Users/dana/Library/Safari/Downloads.plist");
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(f,r#"<plist version="1.0"><dict><key>DownloadHistory</key><array><dict><key>DownloadEntryPath</key><string>~/Downloads/paper.pdf</string><key>DownloadEntryDateAddedKey</key><date>2020-01-02T03:04:05Z</date></dict></array></dict></plist>"#).unwrap();
    let import =
        evidence::import_evidence_blocking(case.path.clone(), source.display().to_string())
            .unwrap();
    let inv = evidence::inventory_evidence_blocking(import.path.clone()).unwrap();
    assert_eq!(inv.profile.system, platform::System::MacOS);
    assert_eq!(inv.artifacts.len(), 6);
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for f in inv.artifacts {
        assert_eq!(f.parser, "macos-web");
        let job = jobs::run_parser_blocking(
            case.path.clone(),
            import.path.clone(),
            f.path,
            root.join("binaries/vamparser-x86_64-pc-windows-msvc.exe")
                .display()
                .to_string(),
            f.parser,
        )
        .unwrap();
        assert_eq!(job.status, "completed", "{}", job.stderr);
    }
    let db = investigation::database(&case.path).unwrap();
    let number = |q| db.query_row(q, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(number("SELECT count(*) FROM events"), 15);
    assert_eq!(number("SELECT count(*) FROM events WHERE path='/Users/dana/Downloads/paper.pdf' AND timestamp_utc='2020-01-02 03:04:05.000000 UTC'"),1);
    let download = number("SELECT id FROM events WHERE path LIKE '%.app'");
    let review = |id| {
        investigation::event_source_record(case.path.clone(), id)
            .unwrap()
            .review
            .unwrap()
    };
    let first = review(download);
    assert_eq!(first.confidence, "Corroborated", "{}", first.reason);
    assert_eq!(first.links.len(), 1);
    assert_eq!(review(first.links[0].event_id).links[0].event_id, download);
    let repeat = review(number("SELECT id FROM events WHERE path='/tmp/a.txt'"));
    assert!(repeat.links.is_empty());
    assert_eq!(repeat.confidence, "Ambiguous");
    assert!(review(number(
        "SELECT event_id FROM mac_web_index WHERE device='remote-device'"
    ))
    .links
    .is_empty());
    let rules = root.parent().unwrap().join("rules");
    assert_eq!(
        detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
        1
    );
    assert_eq!(number("SELECT count(*) FROM detection_lead_events"), 2);
    let writer = rusqlite::Connection::open(db.path().unwrap()).unwrap();
    let add_process = |account: &str, stamp: &str| {
        writer.execute("INSERT INTO events(timestamp_utc,artifact_type,event_type,user,process,summary,parser,source_database,source_table,source_row_id)
    VALUES(?1,'macos_unified','macos_unified_log',?2,'/Users/dana/Downloads/Invoice.pdf.app/Contents/MacOS/Invoice','Sample process','macos-unified','synthetic','macos_activity',?1)",rusqlite::params![stamp,account]).unwrap();
        let log = writer.last_insert_rowid();
        writer.execute("INSERT INTO macos_index(event_id,kind,scope) SELECT ?1,'macos_unified_log',scope FROM macos_index WHERE event_id=?2",[log,download]).unwrap();
    };
    add_process("mike", "2001-01-01 00:00:03.000000 UTC");
    add_process("dana", "2001-01-01 00:00:01.000000 UTC");
    add_process("dana", "2001-01-02 00:00:04.000000 UTC");
    assert_eq!(review(download).links.len(), 1);
    add_process("dana", "2001-01-01 00:00:04.000000 UTC");
    assert_eq!(review(download).links.len(), 2);
    assert_eq!(
        detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
        0
    );
    assert_eq!(number("SELECT count(*) FROM detection_lead_events"), 3);
    let html = fs::read_to_string(
        reports::generate_html_report(case.path.clone(), vec![], vec![], None).unwrap(),
    )
    .unwrap();
    for s in [
        "Mac browser and app activity",
        "VH-MAC-008",
        "Process at the download path",
        "sample.&lt;app&gt;",
        "remote-device",
        "Ambiguous",
    ] {
        assert!(html.contains(s), "Missing {s}")
    }
}

#[test]
fn mac_web_single_file_import_keeps_profile_and_wal() {
    let temp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        temp.path().display().to_string(),
        "Web WAL".into(),
        "Demo".into(),
    )
    .unwrap();
    let dir = temp
        .path()
        .join("capture/Users/sam/Library/Safari/Profiles/1234");
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("History.db");
    let db = rusqlite::Connection::open(&file).unwrap();
    db.execute_batch(
        "PRAGMA journal_mode=WAL;PRAGMA wal_autocheckpoint=0;
 CREATE TABLE history_items(id INTEGER PRIMARY KEY,url TEXT);
 CREATE TABLE history_visits(id INTEGER PRIMARY KEY,visit_time,history_item,title);
 INSERT INTO history_items VALUES(42,'https://example.test/a');
 INSERT INTO history_visits VALUES(1,0.5,42,'Test');",
    )
    .unwrap();
    let originals = || {
        ["History.db", "History.db-wal", "History.db-shm"]
            .map(|name| fs::read(dir.join(name)).unwrap())
    };
    let before = originals();
    let import =
        evidence::import_evidence_blocking(case.path.clone(), file.display().to_string()).unwrap();
    let inv = evidence::inventory_evidence_blocking(import.path.clone()).unwrap();
    assert_eq!(inv.artifacts.len(), 1);
    let f = inv.artifacts.into_iter().next().unwrap();
    assert_eq!(f.parser, "macos-web");
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let job = jobs::run_parser_blocking(
        case.path.clone(),
        import.path.clone(),
        f.path,
        root.join("binaries/vamparser-x86_64-pc-windows-msvc.exe")
            .display()
            .to_string(),
        f.parser,
    )
    .unwrap();
    assert_eq!(job.status, "completed", "{}", job.stderr);
    let audit: serde_json::Value = serde_json::from_slice(&fs::read(job.audit).unwrap()).unwrap();
    assert_eq!(audit["input_files"], 2);
    let case_db = investigation::database(&case.path).unwrap();
    let id:i64=case_db.query_row("SELECT id FROM events WHERE user='sam' AND event_type='macos_web_visit' AND timestamp_utc='2001-01-01 00:00:00.500000 UTC'",[],|r|r.get(0)).unwrap();
    let record = investigation::event_source_record(case.path.clone(), id).unwrap();
    assert_eq!(record.fields["profile"], "1234");
    assert_eq!(record.fields["url"], "https://example.test/a");
    assert_eq!(before, originals());
}

#[test]
fn mac_browser_recovery_across_profiles_and_devices() {
    let temp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        temp.path().display().to_string(),
        "Browser evidence".into(),
        "Demo".into(),
    )
    .unwrap();
    let source = temp.path().join("captured");
    let store = |file: &str, sql: &str| {
        let file = source.join(file);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        rusqlite::Connection::open(file)
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    };
    let visit="CREATE TABLE visits(id INTEGER PRIMARY KEY,url,visit_time,from_visit,transition,originator_cache_guid);
 CREATE TABLE urls(id INTEGER PRIMARY KEY,url,title);INSERT INTO urls VALUES(1,'https://example.test/','Example');
 INSERT INTO visits VALUES(1,1,12622780802000000,0,1,'peer-x');";
    store(
        "Mac/Live/Users/sam/Library/Application Support/Google/Chrome/Default/History",
        visit,
    );
    store(
        "Mac/Snapshots/one/Users/sam/Library/Application Support/Google/Chrome/Default/History",
        &format!("{visit}INSERT INTO visits VALUES(2,1,12622780804000000,0,1,NULL);"),
    );
    store(
        "Other/Live/Users/sam/Library/Application Support/Google/Chrome/Default/History",
        visit,
    );
    store("Mac/Live/Users/sam/Library/Biome/sync/sync.db","CREATE TABLE DevicePeer(device_identifier,me);INSERT INTO DevicePeer VALUES('peer-x',1),('peer-y',0)");
    store(
        "Mac/Live/Users/sam/Library/Application Support/Knowledge/knowledgeC.db",
        "CREATE TABLE ZOBJECT(Z_PK,ZSTREAMNAME,ZSTARTDATE,ZVALUESTRING,ZSOURCE);
 CREATE TABLE ZSOURCE(Z_PK,ZDEVICEID);INSERT INTO ZSOURCE VALUES(10,'peer-y');
 INSERT INTO ZOBJECT VALUES(5,'/app/usage',9,'com.test',10);",
    );
    store(
        "Mac/Live/Users/sam/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2",
        "CREATE TABLE LSQuarantineEvent(LSQuarantineTimeStamp,LSQuarantineDataURLString);
 INSERT INTO LSQuarantineEvent VALUES(6,'https://example.test/other');",
    );
    for user in ["sam", "jay"] {
        store(&format!("Mac/Live/Users/{user}/Library/Application Support/Google/Chrome/Default/Cookies"),"CREATE TABLE cookies(host_key,creation_utc,value);INSERT INTO cookies VALUES('example.test',12622780801000000,'SENSITIVE_FIXTURE')");
    }
    let dir=source.join("Mac/Live/Users/sam/Library/Application Support/Google/Chrome/Default/Local Storage/leveldb");
    fs::create_dir_all(&dir).unwrap();
    for id in ["001.log", "002.ldb"] {
        fs::write(
            dir.join(id),
            b"META:https://storage.test\0SENSITIVE_FIXTURE",
        )
        .unwrap()
    }
    let import =
        evidence::import_evidence_blocking(case.path.clone(), source.display().to_string())
            .unwrap();
    let inv = evidence::inventory_evidence_blocking(import.path.clone()).unwrap();
    assert_eq!(inv.artifacts.len(), 9);
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for f in inv.artifacts {
        assert_eq!(f.parser, "macos-web");
        let job = jobs::run_parser_blocking(
            case.path.clone(),
            import.path.clone(),
            f.path,
            root.join("binaries/vamparser-x86_64-pc-windows-msvc.exe")
                .display()
                .to_string(),
            f.parser,
        )
        .unwrap();
        assert_eq!(job.status, "completed", "{}", job.stderr);
    }
    let db = investigation::database(&case.path).unwrap();
    let count = |sql| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    let review = |id| {
        investigation::event_source_record(case.path.clone(), id)
            .unwrap()
            .review
            .unwrap()
    };
    assert_eq!(
        count("SELECT count(*) FROM events WHERE event_type='browser_storage'"),
        2
    );
    let matching=review(count("SELECT event_id FROM web_activity a JOIN web_sources s ON s.id=a.source_id WHERE a.kind='macos_web_visit' AND s.snapshot IS NOT NULL AND a.device='peer-x'"));
    assert_eq!(matching.links.len(), 1);
    assert!(matching.details.iter().any(|v| v.contains("Synced")));
    let historical = review(count(
        "SELECT event_id FROM web_activity WHERE kind='macos_web_visit' AND device IS NULL",
    ));
    assert!(
        historical.links.is_empty() && historical.details.iter().any(|v| v.contains("Only found"))
    );
    let app = review(count(
        "SELECT event_id FROM web_activity WHERE kind='macos_web_app_usage'",
    ));
    assert!(app.details.iter().any(|v| v.contains("Synced")));
    let related = review(count(
        "SELECT event_id FROM web_activity WHERE kind='macos_web_quarantine'",
    ));
    assert_eq!(related.confidence, "Inferred");
    assert_eq!(related.links.len(), 1);
    assert_eq!(related.links[0].role, "Cookie from this site");
    let writer = rusqlite::Connection::open(db.path().unwrap()).unwrap();
    let quarantine = count("SELECT event_id FROM web_activity WHERE kind='macos_web_quarantine'");
    writer.execute_batch("CREATE TABLE IF NOT EXISTS mac_web_network(event_id INTEGER PRIMARY KEY,scope TEXT,domain TEXT,stamp TEXT,category TEXT)").unwrap();
    let add_host = |user: &str, stamp: &str| {
        writer.execute("INSERT INTO events(timestamp_utc,artifact_type,event_type,user,process,summary,parser,source_database,source_table,source_row_id)
        VALUES(?1,'macos_unified','macos_unified_log',?2,'/usr/sbin/mDNSResponder','qname=example.test','macos-unified','synthetic','macos_activity',?1)",rusqlite::params![stamp,user]).unwrap();
        writer.execute("INSERT INTO mac_web_network SELECT ?1,s.scope,'example.test',?2,'DNS query in Unified Logs' FROM web_sources s JOIN web_activity a ON a.source_id=s.id WHERE a.event_id=?3",
        rusqlite::params![writer.last_insert_rowid(),stamp,quarantine]).unwrap();
    };
    add_host("jay", "2001-01-01 00:00:04.000000 UTC");
    add_host("sam", "2001-01-01 00:05:07.000000 UTC");
    assert_eq!(review(quarantine).links.len(), 1);
    add_host("sam", "2001-01-01 00:05:05.000000 UTC");
    let with_dns = review(quarantine);
    assert_eq!(with_dns.links.len(), 2);
    assert_eq!(with_dns.links[1].role, "DNS query in Unified Logs");
    add_host("sam", "2001-01-01 00:00:05.000000 UTC");
    assert_eq!(review(quarantine).links.len(), 1);
    // 63 nearby cache entries followed by two matching cookies. Counting
    // only the first 64 would create a false link to one of the cookies.
    writer.execute_batch("WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<64)
        INSERT INTO web_activity(event_id,source_id,kind,origin,domain,stamp,confidence)
        SELECT 1000+n.i,a.source_id,CASE WHEN i=64 THEN 'browser_cookie' ELSE 'browser_cache' END,a.origin,a.domain,a.stamp,a.confidence
        FROM n CROSS JOIN web_activity a JOIN web_sources s ON s.id=a.source_id WHERE a.kind='browser_cookie' AND s.account='sam'").unwrap();
    let busy = review(quarantine);
    assert!(busy.links.is_empty());
    assert!(busy
        .details
        .iter()
        .any(|line| line.contains("Too many nearby")));
    writer
        .execute("DELETE FROM web_activity WHERE event_id>1000", [])
        .unwrap();
    writer.execute("INSERT INTO web_locations SELECT event_id,'<untrusted locator>' FROM web_activity WHERE kind='browser_storage'",[]).unwrap();
    writer
        .execute(
            "UPDATE web_activity SET origin='Local' WHERE kind='macos_web_app_usage'",
            [],
        )
        .unwrap();
    assert_eq!(
        review(count(
            "SELECT event_id FROM web_activity WHERE kind='macos_web_app_usage'"
        ))
        .confidence,
        "Conflicting"
    );
    findings::create_finding(
        case.path.clone(),
        "Review download source".into(),
        "Low".into(),
        "Check nearby activity".into(),
        vec![count(
            "SELECT event_id FROM web_activity WHERE kind='macos_web_quarantine'",
        )],
    )
    .unwrap();
    let html = fs::read_to_string(
        reports::generate_html_report(case.path.clone(), vec![], vec![], None).unwrap(),
    )
    .unwrap();
    assert!(
        html.contains("Browser evidence review")
            && html.contains("Matching copies</strong> 1")
            && html.contains("&lt;untrusted locator&gt;")
            && !html.contains("<untrusted locator>")
            && !html.contains("SENSITIVE_FIXTURE")
    );
}

#[test]
fn mac_browser_network_needs_an_explicit_unambiguous_host() {
    use crate::normalize::browser::network_host;
    assert!(network_host("/usr/sbin/mDNSResponder", "", "qname=<private>").is_none());
    assert!(network_host("test", "", "qname=one.test").is_none());
    assert!(network_host("", "com.apple.network", "host=one.test host=two.test").is_none());
    assert_eq!(
        network_host("", "com.apple.network", "host=Example.test.")
            .unwrap()
            .0,
        "example.test"
    );
}

#[test]
#[ignore = "Requires the synthetic VAMPHUNT_MAC_APP_SAMPLE collection"]
fn mac_app_sample_workflow() {
    let tmp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        tmp.path().display().to_string(),
        "Application evidence".into(),
        "Demo".into(),
    )
    .unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let source = std::env::var("VAMPHUNT_MAC_APP_SAMPLE").unwrap();
    let import = evidence::import_evidence_blocking(case.path.clone(), source).unwrap();
    let inv = evidence::inventory_evidence_blocking(import.path.clone()).unwrap();
    assert_eq!(inv.profile.system, platform::System::MacOS);
    let n = inv.artifacts.len();
    for f in inv.artifacts {
        println!("{} {}", f.kind, f.parser);
        let job = jobs::run_parser_blocking(
            case.path.clone(),
            import.path.clone(),
            f.path,
            root.join("binaries/vamparser-x86_64-pc-windows-msvc.exe")
                .display()
                .to_string(),
            f.parser,
        )
        .unwrap();
        assert_eq!(job.status, "completed", "{}", job.stderr);
    }
    assert_eq!(n, 22);
    let db = investigation::database(&case.path).unwrap();
    let count = |sql| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(count("SELECT count(*) FROM events"), 34);
    let permission = count("SELECT event_id FROM mac_apps WHERE state='Allowed'");
    let read = || {
        investigation::event_source_record(case.path.clone(), permission)
            .unwrap()
            .review
            .unwrap()
    };
    let review = read();
    let roles = review
        .links
        .iter()
        .map(|l| l.role.as_str())
        .collect::<Vec<_>>();
    println!("{roles:?}");
    for expected in [
        "Application bundle",
        "File listed by package",
        "Configured startup target",
        "Package receipt",
        "Install history",
        "Earlier download at the package path",
        "Installer result",
        "Quarantine record",
    ] {
        assert!(roles.contains(&expected), "{expected}");
    }
    let rules = root.parent().unwrap().join("rules");
    assert_eq!(
        detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
        4
    );
    assert_eq!(
        detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
        0
    );
    let html = fs::read_to_string(
        reports::generate_html_report(case.path.clone(), vec![], vec![], None).unwrap(),
    )
    .unwrap();
    for k in [
        "VH-MAC-009",
        "VH-MAC-010",
        "VH-MAC-011",
        "Mac installations and permissions",
        "XProtect Remediator",
        "TCCServiceAccessibility",
        "Configured startup target",
    ] {
        assert!(html.contains(k), "{k}");
    }
    assert!(!html.contains("EXCLUDED_CONTROL"));
    // The identical executable in the stand-alone log export has no trusted Mac identity.
    let has_process = || {
        read()
            .links
            .iter()
            .any(|l| l.role == "Process at the executable path")
    };
    assert!(!has_process());
    let writer = rusqlite::Connection::open(db.path().unwrap()).unwrap();
    let add = |stamp: &str, user: &str| {
        writer.execute("INSERT INTO events(timestamp_utc,artifact_type,event_type,user,process,summary,parser,source_database,source_table,source_row_id) VALUES(?1,'macos_unified','macos_unified_log',?2,'/Applications/Field Viewer.app/Contents/MacOS/Field Viewer','Sample process','macos-unified','synthetic','macos_activity',?1)", rusqlite::params![stamp,user]).unwrap();
        let log = writer.last_insert_rowid();
        writer.execute("INSERT INTO macos_index(event_id,kind,scope) SELECT ?1,'macos_unified_log',scope FROM macos_index WHERE event_id=?2",[log,permission]).unwrap();
    };
    add("2026-12-21 08:30:01.000000 UTC", "dana");
    add("2026-12-21 08:31:37.000000 UTC", "other");
    assert!(!has_process());
    add("2026-12-21 08:31:39.000000 UTC", "dana");
    assert!(has_process());
    writer.execute("INSERT INTO mac_apps(event_id,scope,kind,bundle,target) SELECT 8888,scope,kind,bundle,target FROM mac_apps WHERE kind='macos_app_bundle'",[]).unwrap();
    assert!(!has_process());
    assert!(!read()
        .links
        .iter()
        .any(|l| l.role == "Configured startup target"));
}

#[test]
fn mac_permission_requires_a_unique_bundle_in_the_right_account() {
    let tmp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        tmp.path().display().to_string(),
        "Permissions".into(),
        "Test".into(),
    )
    .unwrap();
    let folder = Path::new(&case.path).join("EVIDENCE/Mac");
    let exe =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("binaries/vamparser-x86_64-pc-windows-msvc.exe");
    let put = |path: &str, body: &str| {
        let p = folder.join(path);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(
            p,
            format!("<plist version=\"1.0\"><dict>{body}</dict></plist>"),
        )
        .unwrap();
    };
    let app="<key>CFBundleIdentifier</key><string>org.example.Viewer</string><key>CFBundleExecutable</key><string>Viewer</string>";
    for user in ["alex", "jamie"] {
        put(
            &format!("Users/{user}/Applications/Viewer.app/Contents/Info.plist"),
            app,
        );
        put(&format!("Users/{user}/Library/LaunchAgents/demo.plist"), &format!("<key>Label</key><string>org.example.Viewer</string><key>Program</key><string>/Users/{user}/Applications/Viewer.app/Contents/MacOS/Viewer</string><key>RunAtLoad</key><true/>"));
    }
    let tcc = folder.join("Users/alex/Library/Application Support/com.apple.TCC/TCC.db");
    fs::create_dir_all(tcc.parent().unwrap()).unwrap();
    rusqlite::Connection::open(tcc).unwrap().execute_batch("CREATE TABLE access(client,client_type,auth_value,service);
    INSERT INTO access VALUES('org.example.Viewer',0,2,'kTCCServiceAccessibility'),('org.example.Viewer',0,0,'kTCCServiceScreenCapture'),('/Users/jamie/Applications/Viewer.app/Contents/MacOS/Viewer',1,2,'kTCCServicePostEvent');").unwrap();
    let input = folder.parent().unwrap().display().to_string();
    let inventory = evidence::inventory_evidence_blocking(input.clone()).unwrap();
    assert_eq!(inventory.artifacts.len(), 5);
    for a in inventory.artifacts {
        let job = jobs::run_parser_blocking(
            case.path.clone(),
            input.clone(),
            a.path,
            exe.display().to_string(),
            a.parser,
        )
        .unwrap();
        assert_eq!(job.status, "completed", "{}", job.stderr);
    }
    let db = investigation::database(&case.path).unwrap();
    let check = |service| {
        let id = db
            .query_row(
                "SELECT event_id FROM mac_apps WHERE service=?",
                [service],
                |r| r.get::<_, i64>(0),
            )
            .unwrap();
        crate::mac_apps::review(&db, id).unwrap().unwrap()
    };
    let links = check("kTCCServiceAccessibility").links;
    assert_eq!(links.len(), 2);
    assert!(links.iter().any(|l| l.role == "Configured startup target"));
    assert!(check("kTCCServicePostEvent").links.is_empty());
    let rules = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("rules");
    assert_eq!(
        detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
        1
    );
}

#[test]
fn single_mac_receipt_import_preserves_the_pair_only() {
    let tmp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        tmp.path().display().to_string(),
        "Receipts".into(),
        "Test".into(),
    )
    .unwrap();
    let folder = tmp.path().join("Mac/private/var/db/receipts");
    fs::create_dir_all(&folder).unwrap();
    for name in ["example.pkg.plist", "example.pkg.bom", "other.bom"] {
        fs::write(folder.join(name), name).unwrap();
    }
    let import = evidence::import_evidence_blocking(
        case.path.clone(),
        folder.join("example.pkg.bom").display().to_string(),
    )
    .unwrap();
    let inventory = evidence::inventory_evidence_blocking(import.path).unwrap();
    assert_eq!(inventory.artifacts.len(), 1);
    let dir = Path::new(&inventory.artifacts[0].path);
    assert!(dir.join("example.pkg.bom").is_file());
    assert!(dir.join("example.pkg.plist").is_file());
    assert!(!dir.join("other.bom").exists());
}

#[test]
#[ignore = "Requires the generated VAMPHUNT_MAC_ACCESS_SAMPLE collection"]
fn mac_access_sample_workflow() {
    let temp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        temp.path().display().to_string(),
        "Mac access".into(),
        "Demo".into(),
    )
    .unwrap();
    let sample = std::env::var("VAMPHUNT_MAC_ACCESS_SAMPLE").unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let exe = root.join("binaries/vamparser-x86_64-pc-windows-msvc.exe");
    let import = evidence::import_evidence_blocking(case.path.clone(), sample).unwrap();
    let inv = evidence::inventory_evidence_blocking(import.path.clone()).unwrap();
    assert_eq!(inv.profile.system, platform::System::MacOS);
    assert_eq!(inv.artifacts.len(), 15);
    for input in inv.artifacts.into_iter().rev() {
        assert!(input.parser.starts_with("macos-"), "{}", input.path);
        let job = jobs::run_parser_blocking(
            case.path.clone(),
            import.path.clone(),
            input.path,
            exe.display().to_string(),
            input.parser,
        )
        .unwrap();
        assert_eq!(job.status, "completed", "{} {:?}", job.stderr, job.parser);
    }
    let db = investigation::database(&case.path).unwrap();
    let count = |sql| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(count("SELECT count(*) FROM events"), 25);
    assert_eq!(
        count("SELECT count(*) FROM events WHERE host='Studio-Mac'"),
        22
    );
    assert_eq!(
        count("SELECT count(*) FROM events WHERE summary LIKE '%EXCLUDED%'"),
        0
    );
    assert_eq!(
        count("SELECT count(*) FROM events WHERE user='dana' AND event_type='macos_access_denied'"),
        1
    );
    let view = |id| investigation::event_source_record(case.path.clone(), id).unwrap();
    let first = view(count(
        "SELECT id FROM events WHERE event_type='macos_access_ssh_ok' AND user='dana'",
    ));
    let auth = first.review.unwrap();
    assert_eq!(auth.links.len(), 4);
    assert!(auth
        .links
        .iter()
        .any(|l| l.role == "Matching authorized key"));
    assert_eq!(
        view(count(
            "SELECT id FROM events WHERE event_type='macos_access_sudo'"
        ))
        .review
        .unwrap()
        .links
        .len(),
        2
    );
    assert_eq!(
        view(count(
            "SELECT event_id FROM mac_access WHERE program='/usr/bin/whoami'"
        ))
        .review
        .unwrap()
        .links[0]
            .role,
        "Terminal session marker"
    );
    let denied = view(count(
        "SELECT id FROM events WHERE event_type='macos_access_denied'",
    ));
    assert_eq!(denied.fields["account"], "dana");
    assert_eq!(denied.review.unwrap().confidence, "Denied");
    assert!(view(count(
        "SELECT event_id FROM mac_access WHERE program='sudo'"
    ))
    .fields["command"]
        .as_str()
        .unwrap()
        .contains("EXCLUDED_ARGUMENT"));
    let rules = root.parent().unwrap().join("rules");
    for n in [4, 0] {
        assert_eq!(
            detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
            n
        );
    }
    let html = fs::read_to_string(
        reports::generate_html_report(case.path.clone(), vec![], vec![], None).unwrap(),
    )
    .unwrap();
    for s in [
        "Mac Terminal and remote access",
        "VH-MAC-012",
        "VH-MAC-013",
        "VH-MAC-014",
        "VH-MAC-015",
        "Matching authorized key",
        "Earlier failed authentication",
        "Saved sudo command",
        "Terminal session marker",
    ] {
        assert!(html.contains(s), "Missing {s}");
    }
    assert!(!html.contains("EXCLUDED_"));
}

#[test]
fn mac_access_login_comparison_respects_time_host_user_service_and_prior_success() {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE mac_access(event_id INTEGER PRIMARY KEY,scope,account,peer,kind,stamp,setting);
 INSERT INTO mac_access VALUES
 (1,'Mac','dana','192.0.2.7','macos_access_ssh_ok','2026-01-01 10:00:00.000000 UTC',NULL),
 (2,'Mac','dana','192.0.2.7','macos_access_ssh_failed','2026-01-01 09:50:00.000000 UTC',NULL),
 (3,'Mac','dana','192.0.2.7','macos_access_ssh_failed','2026-01-01 09:49:59.999999 UTC',NULL),
 (4,'Mac','dana','192.0.2.7','macos_access_ssh_failed','2026-01-01 09:50:00.000000 UTC',NULL),
 (5,'Mac','dana','192.0.2.7','macos_access_ssh_failed','2026-01-01 09:51:00.000000 UTC','Invalid user'),
 (6,'Mac','dana','192.0.2.7','macos_access_screen_failed','2026-01-01 09:52:00.000000 UTC',NULL),
 (7,'Mac','dana','192.0.2.8','macos_access_ssh_failed','2026-01-01 09:53:00.000000 UTC',NULL),
 (8,'Mac','alex','192.0.2.7','macos_access_ssh_failed','2026-01-01 09:54:00.000000 UTC',NULL),
 (9,'Other','dana','192.0.2.7','macos_access_ssh_failed','2026-01-01 09:55:00.000000 UTC',NULL),
 (10,'Mac','dana','192.0.2.7','macos_access_ssh_failed','2026-01-01 10:00:00.000000 UTC',NULL),
 (11,'Mac','dana','192.0.2.7','macos_access_ssh_failed',NULL,NULL),
 (12,'Mac','dana','192.0.2.7','macos_access_ssh_failed','2026-01-01 09:59:00.000000 UTC',NULL);").unwrap();
    let check = || crate::mac_access::failures(&db, 1).unwrap();
    assert_eq!(check(), [12, 2]);
    db.execute("INSERT INTO mac_access VALUES(13,'Mac','dana','192.0.2.7','macos_access_ssh_ok','2026-01-01 09:58:00.000000 UTC',NULL)",[]).unwrap();
    assert_eq!(check(), [12]);
    db.execute(
        "UPDATE mac_access SET kind='macos_access_screen_ok' WHERE event_id=1",
        [],
    )
    .unwrap();
    assert_eq!(check(), [6]);
}

#[test]
fn shared_user_files_do_not_switch_windows_rule_scope_or_reclassify_linux() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let save = |name: &str, body: &[u8]| {
        let file = dir.join(name);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, body).unwrap();
    };
    save("Users/test/.ssh/authorized_keys", b"# public settings");
    save("Users/test/.ssh/known_hosts", b"# settings");
    save("Users/test/.ssh/id_ed25519", b"excluded");
    save("Users/test/.bash_history", b"pwd");
    save("home/test/.zsh_history", b"pwd");
    save("home/test/.ssh/authorized_keys", b"# settings");
    let inv = || evidence::inventory_evidence_blocking(dir.display().to_string()).unwrap();
    assert_eq!(inv().profile.system, platform::System::Unknown);
    save("Windows/System32/winevt/Logs/System.evtx", b"ElfFile\0");
    let win = inv();
    assert_eq!(win.profile.system, platform::System::Windows);
    assert!(win
        .artifacts
        .iter()
        .all(|a| !a.parser.starts_with("macos-")));
    save("private/etc/ssh/sshd_config", b"PermitRootLogin no");
    let mixed = inv();
    assert_eq!(mixed.profile.system, platform::System::Mixed);
    assert!(mixed
        .artifacts
        .iter()
        .all(|a| !a.path.ends_with("id_ed25519")));
    assert_eq!(
        mixed
            .artifacts
            .iter()
            .filter(|a| a.parser == "macos-access")
            .count(),
        4
    );
    assert_eq!(
        mixed
            .artifacts
            .iter()
            .filter(|a| a.parser.starts_with("linux-"))
            .count(),
        2
    );
}

#[test]
fn mac_access_single_file_import_preserves_user_and_session() {
    let temp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        temp.path().display().to_string(),
        "Terminal".into(),
        "Demo".into(),
    )
    .unwrap();
    let file = temp
        .path()
        .join("Mac/Users/test/.zsh_sessions/TEST-01.historynew");
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(&file, ": 1655555000:0;pwd\n").unwrap();
    let import =
        evidence::import_evidence_blocking(case.path.clone(), file.display().to_string()).unwrap();
    let inv = evidence::inventory_evidence_blocking(import.path.clone()).unwrap();
    assert_eq!(inv.artifacts.len(), 1);
    let a = &inv.artifacts[0];
    assert_eq!(a.parser, "macos-access");
    let exe =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("binaries/vamparser-x86_64-pc-windows-msvc.exe");
    let job = jobs::run_parser_blocking(
        case.path.clone(),
        import.path,
        a.path.clone(),
        exe.display().to_string(),
        a.parser.clone(),
    )
    .unwrap();
    assert_eq!(job.status, "completed", "{}", job.stderr);
    let db = investigation::database(&case.path).unwrap();
    let id:i64=db.query_row("SELECT event_id FROM mac_access WHERE session='TEST-01' AND account='test' AND program='pwd'",[],|r|r.get(0)).unwrap();
    let record = investigation::event_source_record(case.path.clone(), id).unwrap();
    assert_eq!(record.fields["command"], "pwd");
    assert_eq!(record.review.unwrap().confidence, "Saved");
}

#[test]
#[ignore = "Exercises a generated 100,000-command history with the release parser"]
fn mac_access_large_history() {
    use std::io::Write;
    let temp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        temp.path().display().to_string(),
        "Large history".into(),
        "Test".into(),
    )
    .unwrap();
    let path = Path::new(&case.path).join("EVIDENCE/Studio/Users/test/.zsh_history");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    {
        let mut file = std::io::BufWriter::new(fs::File::create(&path).unwrap());
        for i in 0..100000 {
            writeln!(file, ": {}:0;echo PRIVATE_TEST_{i}", 1609459200 + i).unwrap();
        }
        file.flush().unwrap();
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let exe = root.join("binaries/vamparser-x86_64-pc-windows-msvc.exe");
    let started = std::time::Instant::now();
    let job = jobs::run_parser_blocking(
        case.path.clone(),
        Path::new(&case.path).join("EVIDENCE").display().to_string(),
        path.display().to_string(),
        exe.display().to_string(),
        "macos-access".into(),
    )
    .unwrap();
    assert_eq!(job.status, "completed", "{}", job.stderr);
    assert_eq!(job.normalized, 100000);
    println!("Parse, hash and normalize {:?}", started.elapsed());
    let db = investigation::database(&case.path).unwrap();
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM events WHERE summary LIKE '%PRIVATE_TEST_%'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    let started = std::time::Instant::now();
    let records =
        investigation::timeline_events(case.path.clone(), "macos_access_history".into(), 100)
            .unwrap();
    println!("Read 100 events {:?}", started.elapsed());
    assert_eq!(records.len(), 100);
    assert_eq!(
        investigation::event_source_record(case.path.clone(), records[0].id)
            .unwrap()
            .fields["command"],
        "echo PRIVATE_TEST_99999"
    );
    findings::create_finding(
        case.path.clone(),
        "Review saved history".into(),
        "Low".into(),
        "Check the command source.".into(),
        vec![records[0].id],
    )
    .unwrap();
    let started = std::time::Instant::now();
    let rules = root.parent().unwrap().join("rules");
    assert_eq!(
        detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
        0
    );
    let html = fs::read_to_string(
        reports::generate_html_report(case.path.clone(), vec![], vec![], None).unwrap(),
    )
    .unwrap();
    println!("Correlate and report {:?}", started.elapsed());
    assert!(html.contains("Showing 25 records"));
    assert!(!html.contains("PRIVATE_TEST_"));
    assert!(html.len() < 1000000);
}

#[test]
#[ignore = "Requires the generated VAMPHUNT_MAC_NETWORK_SAMPLE collection"]
fn mac_network_sample_workflow() {
    let temp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        temp.path().display().to_string(),
        "Mac networks".into(),
        "Demo".into(),
    )
    .unwrap();
    let sample = std::env::var("VAMPHUNT_MAC_NETWORK_SAMPLE").unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let exe = root.join("binaries/vamparser-x86_64-pc-windows-msvc.exe");
    let import = evidence::import_evidence_blocking(case.path.clone(), sample).unwrap();
    let inv = evidence::inventory_evidence_blocking(import.path.clone()).unwrap();
    assert_eq!(inv.profile.system, platform::System::MacOS);
    assert_eq!(
        inv.artifacts.len(),
        10,
        "{:?}",
        inv.artifacts.iter().map(|v| &v.path).collect::<Vec<_>>()
    );
    for input in inv.artifacts.into_iter().rev() {
        assert!(input.parser.starts_with("macos-"), "{}", input.path);
        let job = jobs::run_parser_blocking(
            case.path.clone(),
            import.path.clone(),
            input.path,
            exe.display().to_string(),
            input.parser,
        )
        .unwrap();
        assert_eq!(job.status, "completed", "{} {:?}", job.stderr, job.parser);
    }
    let db = investigation::database(&case.path).unwrap();
    let count = |sql: &str| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(count("SELECT count(*) FROM events"), 30);
    assert_eq!(count("SELECT count(*) FROM mac_network"), 26);
    assert_eq!(
        count("SELECT count(*) FROM events WHERE event_type='macos_net_mount'"),
        1
    );
    assert_eq!(
        count("SELECT count(*) FROM events WHERE event_type='macos_fsevent'"),
        2
    );
    assert_eq!(
        count("SELECT count(*) FROM mac_network WHERE kind='macos_net_lease' AND ip='192.0.2.27'"),
        1
    );
    assert_eq!(
        count(
            "SELECT count(*) FROM events WHERE event_type='macos_net_usage' AND host='Studio-Mac'"
        ),
        3
    );
    assert!(count("SELECT count(*) FROM relationships WHERE target_type='Wi-Fi network' AND target_value LIKE 'Guest @ %'")>0);
    let view = |condition: &str| {
        investigation::event_source_record(
            case.path.clone(),
            count(&format!(
                "SELECT event_id FROM mac_network WHERE {condition}"
            )),
        )
        .unwrap()
    };
    let join = view("kind='macos_net_join' AND ssid='Guest'");
    assert_eq!(join.review.unwrap().links[0].role, "Matching DHCP lease");
    assert_eq!(join.fields["security"], "Open");
    assert!(view("kind='macos_net_join' AND ssid='guest'")
        .review
        .unwrap()
        .links
        .is_empty());
    assert_eq!(
        view("kind='macos_net_lease'").review.unwrap().links.len(),
        2
    );
    assert_eq!(
        view("kind='macos_net_mount'").review.unwrap().links.len(),
        1
    );
    assert_eq!(
        view("kind='macos_net_fs_mount'").fields["mount_path"],
        "/Volumes/Field"
    );
    assert_eq!(
        view("kind='macos_net_mass_storage'").fields["serial"],
        "LAB-001"
    );
    let rules = root.parent().unwrap().join("rules");
    for n in [3, 0] {
        assert_eq!(
            detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
            n
        );
    }
    let html = fs::read_to_string(
        reports::generate_html_report(case.path.clone(), vec![], vec![], None).unwrap(),
    )
    .unwrap();
    for s in [
        "Mac networks and external devices",
        "VH-MAC-016",
        "VH-MAC-017",
        "VH-MAC-018",
        "Matching DHCP lease",
        "Same volume in USB and storage inventory",
        "Same disk number and boot",
        "Field &lt;Drive&gt;",
        "StudioSync",
        "192.0.2.27",
    ] {
        assert!(html.contains(s), "Missing {s}");
    }
    assert!(!html.contains("EXCLUDED_") && !html.contains("Field <Drive>"));
}

#[test]
fn mac_network_rejects_ambiguous_joins_and_distinct_boot_sessions() {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE events(id INTEGER PRIMARY KEY,timestamp_utc,summary,user,process);
        INSERT INTO events VALUES(1,NULL,'join',NULL,NULL),(2,NULL,'lease',NULL,NULL);
        CREATE TABLE mac_network(event_id INTEGER PRIMARY KEY,scope,kind,ssid_hex,stamp,ip,disk,boot);
        INSERT INTO mac_network VALUES
        (1,'A','macos_net_join','6162','2026-10-04 10:30:00.000002 UTC',NULL,NULL,NULL),
        (2,'A','macos_net_lease','6162','2026-10-04 10:32:00.000002 UTC','192.0.2.18',NULL,NULL),
        (3,'A','macos_net_lease','6162','2026-10-04 10:32:00.000003 UTC','192.0.2.19',NULL,NULL),
        (4,'B','macos_net_lease','6162','2026-10-04 10:30:15.000002 UTC','192.0.2.18',NULL,NULL),
        (5,'A','macos_net_lease','6162',NULL,'192.0.2.18',NULL,NULL),
        (6,'A','macos_net_lease','4142','2026-10-04 10:30:00.000002 UTC','192.0.2.18',NULL,NULL),
        (7,'A','macos_net_saved','6162','2026-10-04 10:30:00.000002 UTC',NULL,NULL,NULL),
        (8,'A','macos_net_mount',NULL,'2026-10-04 10:30:00.000002 UTC',NULL,'disk1','11111111-2222-3333-4444-555555555555'),
        (9,'A','macos_net_unmount',NULL,'2026-10-04 10:30:14.000002 UTC',NULL,'disk1','11111111-2222-3333-4444-555555555556');").unwrap();
    let check = |id| crate::mac_network::review(&db, id).unwrap().unwrap().links;
    assert_eq!(check(1)[0].event_id, 2);
    assert!(check(7).is_empty() && check(8).is_empty());
    db.execute("UPDATE mac_network SET scope='A' WHERE event_id=4", [])
        .unwrap();
    assert!(check(1).is_empty());
    db.execute("UPDATE mac_network SET scope='B' WHERE event_id=4", [])
        .unwrap();
    db.execute(
        "UPDATE mac_network SET kind='macos_net_join' WHERE event_id=7",
        [],
    )
    .unwrap();
    assert!(check(1).is_empty());
}

#[test]
fn mac_network_single_database_import_keeps_only_matching_sidecars() {
    let tmp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        tmp.path().display().to_string(),
        "Usage".into(),
        "Demo".into(),
    )
    .unwrap();
    let dir = tmp.path().join("Mac/private/var/networkd/db");
    fs::create_dir_all(&dir).unwrap();
    let input = dir.join("netusage.sqlite");
    fs::write(&input, b"SQLite format 3\0").unwrap();
    for name in [
        "netusage.sqlite-wal",
        "netusage.sqlite-journal",
        "extra.sqlite-wal",
        "netusage.sqlite-shm",
    ] {
        fs::write(dir.join(name), name).unwrap();
    }
    let import =
        evidence::import_evidence_blocking(case.path, input.display().to_string()).unwrap();
    let inv = evidence::inventory_evidence_blocking(import.path).unwrap();
    assert_eq!(inv.artifacts.len(), 1);
    assert_eq!(inv.artifacts[0].parser, "macos-network");
    let copy = Path::new(&inv.artifacts[0].path);
    assert!(copy.ends_with("private/var/networkd/db/netusage.sqlite"));
    assert!(copy.with_file_name("netusage.sqlite-wal").is_file());
    assert!(copy.with_file_name("netusage.sqlite-journal").is_file());
    assert!(!copy.with_file_name("extra.sqlite-wal").exists());
    assert!(!copy.with_file_name("netusage.sqlite-shm").exists());
    assert!(
        evidence::companion_names("macos-network", std::ffi::OsStr::new("hardware.json"))
            .is_empty()
    );
    assert!(
        evidence::macos_artifact(Path::new("unrelated.json"), br#"{"name":"Drive"}"#).is_none()
    );
}

#[test]
#[ignore = "Generates a 100,000-row network usage database for the packaged parser"]
fn mac_network_large_usage() {
    let temp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        temp.path().display().to_string(),
        "Usage".into(),
        "Test".into(),
    )
    .unwrap();
    let evidence = Path::new(&case.path).join("EVIDENCE");
    let input = evidence.join("Studio/private/var/networkd/db/netusage.sqlite");
    fs::create_dir_all(input.parent().unwrap()).unwrap();
    let db = rusqlite::Connection::open(&input).unwrap();
    db.execute_batch("CREATE TABLE ZPROCESS(Z_PK INTEGER PRIMARY KEY,ZPROCNAME TEXT,ZTIMESTAMP REAL);
        CREATE TABLE ZLIVEUSAGE(Z_PK INTEGER PRIMARY KEY,ZHASPROCESS INTEGER,ZWIFIOUT INTEGER);
        WITH RECURSIVE seq(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM seq WHERE i<100000)
        INSERT INTO ZPROCESS SELECT i,'Process-'||(i%500),800000000+i FROM seq;
        INSERT INTO ZLIVEUSAGE SELECT Z_PK,Z_PK,CASE WHEN Z_PK=100000 THEN 1073741824 ELSE Z_PK END FROM ZPROCESS;").unwrap();
    drop(db);
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let parser = root.join("binaries/vamparser-x86_64-pc-windows-msvc.exe");
    let t = std::time::Instant::now();
    let job = jobs::run_parser_blocking(
        case.path.clone(),
        evidence.display().to_string(),
        input.display().to_string(),
        parser.display().to_string(),
        "macos-network".into(),
    )
    .unwrap();
    assert_eq!(job.status, "completed", "{}", job.stderr);
    assert_eq!(job.normalized, 100000);
    println!("Parse, hash and normalize {:?}", t.elapsed());
    let t = std::time::Instant::now();
    let page =
        investigation::timeline_events(case.path.clone(), "macos_net_usage".into(), 100).unwrap();
    assert_eq!(page.len(), 100);
    println!("Read 100 events {:?}", t.elapsed());
    let source = investigation::event_source_record(case.path.clone(), page[0].id).unwrap();
    assert_eq!(source.fields["bytes_out"], 1073741824);
    let t = std::time::Instant::now();
    let rules = root.parent().unwrap().join("rules");
    assert_eq!(
        detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
        1
    );
    let html = fs::read_to_string(
        reports::generate_html_report(case.path.clone(), vec![], vec![], None).unwrap(),
    )
    .unwrap();
    println!("Correlate and report {:?}", t.elapsed());
    assert!(html.contains("Showing 25 records") && html.contains("VH-MAC-018"));
    assert!(html.len() < 1000000);
}

#[test]
#[ignore = "Requires the generated VAMPHUNT_MAC_FILES_SAMPLE collection"]
fn mac_files_sample_workflow() {
    let temp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        temp.path().display().to_string(),
        "Mac files".into(),
        "Demo".into(),
    )
    .unwrap();
    let sample = std::env::var("VAMPHUNT_MAC_FILES_SAMPLE").unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let exe = root.join("binaries/vamparser-x86_64-pc-windows-msvc.exe");
    let import = evidence::import_evidence_blocking(case.path.clone(), sample).unwrap();
    let inv = evidence::inventory_evidence_blocking(import.path.clone()).unwrap();
    assert_eq!(inv.profile.system, platform::System::MacOS);
    let store = inv
        .artifacts
        .iter()
        .any(|v| v.kind == "Mac Spotlight index");
    assert_eq!(
        inv.artifacts.len(),
        if store { 12 } else { 11 },
        "{:?}",
        inv.artifacts.iter().map(|v| &v.path).collect::<Vec<_>>()
    );
    for input in inv.artifacts.into_iter().rev() {
        assert!(input.parser.starts_with("macos-"), "{}", input.path);
        let job = jobs::run_parser_blocking(
            case.path.clone(),
            import.path.clone(),
            input.path,
            exe.display().to_string(),
            input.parser,
        )
        .unwrap();
        assert_eq!(job.status, "completed", "{} {:?}", job.stderr, job.parser);
    }
    let db = investigation::database(&case.path).unwrap();
    let count = |sql: &str| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(
        count("SELECT count(*) FROM events"),
        if store { 20 } else { 17 }
    );
    assert_eq!(
        count("SELECT count(*) FROM mac_files WHERE kind='macos_files_trash'"),
        3
    );
    assert_eq!(
        count("SELECT count(*) FROM mac_files WHERE kind='macos_files_putback'"),
        2
    );
    assert_eq!(count("SELECT count(*) FROM mac_files WHERE account IS NULL AND target='/.Trashes/501/Field.txt'"),1);
    let view = |c: &str| {
        investigation::event_source_record(
            case.path.clone(),
            count(&format!("SELECT event_id FROM mac_files WHERE {c}")),
        )
        .unwrap()
    };
    assert_eq!(
        view("target='/Users/dana/.Trash/Brief 2.pdf'").fields["original_path"],
        "/Users/dana/Documents/Brief.pdf"
    );
    assert_eq!(
        view("target='/Users/dana/.Trash/Old.pdf'")
            .review
            .unwrap()
            .confidence,
        "Metadata only"
    );
    assert_eq!(
        view("target='/Users/dana/Documents/Brief.pdf'")
            .review
            .unwrap()
            .links[0]
            .role,
        "Matching Trash destination"
    );
    assert!(view("target='/Users/dana/Desktop/Brief.pdf'")
        .review
        .unwrap()
        .links
        .is_empty());
    assert_eq!(
        view("kind='macos_files_search'").fields["search_text"],
        "EXCLUDED_SEARCH"
    );
    assert_eq!(
        view("kind='macos_files_shortcut'").review.unwrap().links[0].role,
        "Matching download path"
    );
    assert_eq!(
        count("SELECT count(*) FROM relationships WHERE relation='Finder Put Back destination'"),
        1
    );
    if store {
        assert_eq!(
            view("kind='macos_files_index' AND target='/LICENSE'").fields["file_id"],
            "18"
        );
        assert_eq!(
            view("kind='macos_files_recent' AND target='/LICENSE'")
                .review
                .unwrap()
                .links[0]
                .role,
            "Matching Spotlight path"
        );
    }
    let rules = root.parent().unwrap().join("rules");
    for n in [3, 0] {
        assert_eq!(
            detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
            n
        );
    }
    let html = fs::read_to_string(
        reports::generate_html_report(case.path.clone(), vec![], vec![], None).unwrap(),
    )
    .unwrap();
    for s in [
        "Mac file activity and Trash",
        "VH-MAC-019",
        "VH-MAC-020",
        "VH-MAC-021",
        "Matching recent item",
        "Matching download path",
        "Checklist &lt;2&gt;.pdf",
        "Metadata only",
    ] {
        assert!(html.contains(s), "Missing {s}");
    }
    assert!(!html.contains("EXCLUDED_") && !html.contains("Checklist <2>.pdf"));
}

#[test]
fn mac_files_names_alone_and_ambiguous_paths_cannot_link_records() {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE events(id INTEGER PRIMARY KEY,timestamp_utc,summary,user,process);
        INSERT INTO events VALUES(2,NULL,'recent',NULL,NULL);
        CREATE TABLE mac_files(event_id INTEGER PRIMARY KEY,scope,account,kind,target,original,note,size);
        INSERT INTO mac_files VALUES
        (1,'MacA','a','macos_files_trash','/Users/a/.Trash/x','/Shared/x',NULL,1),
        (2,'MacA','a','macos_files_recent','/Shared/x',NULL,NULL,NULL),
        (3,'MacA','b','macos_files_recent','/Shared/x',NULL,NULL,NULL),
        (4,'MacB','a','macos_files_recent','/Shared/x',NULL,NULL,NULL),
        (5,'MacA','a','macos_files_recent','/Shared/X',NULL,NULL,NULL),
        (6,'MacA','a','macos_files_recent','/Other/x',NULL,NULL,NULL),
        (7,'MacA',NULL,'macos_files_index','/Users/a/.Trash/x',NULL,NULL,2);").unwrap();
    let review = || crate::mac_files::review(&db, 1).unwrap().unwrap();
    assert_eq!(review().links.len(), 1);
    assert_eq!(review().links[0].event_id, 2);
    db.execute("UPDATE mac_files SET scope='MacA' WHERE event_id=4", [])
        .unwrap();
    assert!(review().links.is_empty());
    db.execute("UPDATE mac_files SET scope='MacB' WHERE event_id=4", [])
        .unwrap();
    db.execute(
        "UPDATE mac_files SET note='Inherited from folder' WHERE event_id=1",
        [],
    )
    .unwrap();
    assert!(review().links.is_empty());
}

#[test]
fn mac_files_import_picks_only_spotlight_maps_and_preserves_scope() {
    let temp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        temp.path().display().to_string(),
        "Mac files".into(),
        "Test".into(),
    )
    .unwrap();
    let dir = temp.path().join("Mac/.Spotlight-V100/Store-V2/ID");
    fs::create_dir_all(&dir).unwrap();
    for name in [
        "store.db",
        ".store.db",
        "dbStr-1.map.data",
        "dbStr-5.map.header",
        "dbStr-9.map.data",
        "unrelated",
    ] {
        fs::write(dir.join(name), b"8tsd").unwrap();
    }
    let import = evidence::import_evidence_blocking(
        case.path.clone(),
        dir.join("store.db").display().to_string(),
    )
    .unwrap();
    let inv = evidence::inventory_evidence_blocking(import.path).unwrap();
    assert_eq!(inv.artifacts.len(), 1);
    let store = Path::new(&inv.artifacts[0].path);
    assert!(store.ends_with(".Spotlight-V100/Store-V2/ID/store.db"));
    assert!(store.with_file_name("dbStr-1.map.data").is_file());
    assert!(store.with_file_name("dbStr-5.map.header").is_file());
    assert!(!store.with_file_name("dbStr-9.map.data").exists());
    assert!(!store.with_file_name(".store.db").exists());
    assert!(evidence::macos_artifact(Path::new("store.db"), b"SQLite format 3\0").is_none());
    assert!(evidence::macos_artifact(Path::new("Other.sfl3"), b"bplist00").is_none());
}

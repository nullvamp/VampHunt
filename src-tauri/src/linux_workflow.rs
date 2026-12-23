use super::*;
use std::{fs, path::Path};

#[test]
fn package_network_and_desktop_records_link_back_to_the_correct_source() {
    let tmp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        tmp.path().display().to_string(),
        "Linux activity".into(),
        "Training".into(),
    )
    .unwrap();
    let evidence = Path::new(&case.path).join("EVIDENCE");
    for (relative,text) in [
        ("var/log/apt/history.log","Start-Date: 2025-01-01  10:00:00\nCommandline: PRIVATEARG\nRequested-By: sam (1000)\nRemove: audio:amd64 (1), auditd:amd64 (2)\nEnd-Date: 2025-01-01  10:00:02\nStart-Date: 2025-01-01  11:00:00\nRemove: rsyslog:amd64 (1)\n"),
        ("var/log/pacman.log","[2025-01-01T10:00:00+0300] [ALPM] upgraded audit (1 -> 2)\n"),
        ("proc/net/tcp","sl local_address rem_address st\n0: 00000000:0016 00000000:0000 0A 0:0 0:0 0 0 0 442\n1: 0100007F:0016 00000000:0000 0A 0:0 0:0 0 0 0 443\n2: 00000000:0016 020200C0:0035 01 0:0 0:0 0 1000 0 444\n"),
        ("etc/hosts","192.0.2.2 demo demo.test\n"),
        ("var/log/ufw.log","Dec 21 08:12:31 lab kernel: [UFW BLOCK] IN=eth0 OUT= SRC=192.0.2.4 DST=192.0.2.5 PROTO=TCP SPT=12345 DPT=22\n"),
        ("home/sam/.local/share/recently-used.xbel",r#"<xbel><bookmark href="file:///etc/hosts" visited="2025-01-01T09:00:00Z"><application name="Reader" exec="PRIVATEARG"/></bookmark></xbel>"#),
        ("home/sam/.local/share/Trash/info/log.trashinfo","[Trash Info]\nPath=/var/log/demo%20log\nDeletionDate=2025-01-01T10:00:00\n"),
        ("home/sam/.local/share/Trash/info/other.trashinfo","[Trash Info]\nPath=/etc/../tmp/demo\nDeletionDate=2025-01-01T10:00:00\n"),
        ("other/history.log","Generic history"),
        ("other/tcp","sl local_address rem_address st\n"),
        ("Windows/System32/drivers/etc/hosts","127.0.0.1 localhost\n")
    ]{
        let p=evidence.join(relative);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p,text).unwrap();
    }
    let inv = evidence::inventory_evidence_blocking(evidence.display().to_string()).unwrap();
    assert_eq!(inv.profile.system, platform::System::Linux);
    assert_eq!(inv.artifacts.len(), 8);
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let executable = root.join("binaries/vamparser-x86_64-pc-windows-msvc.exe");
    for file in inv.artifacts {
        let job = jobs::run_parser_blocking(
            case.path.clone(),
            evidence.display().to_string(),
            file.path,
            executable.display().to_string(),
            file.parser,
        )
        .unwrap();
        assert_eq!(job.status, "completed", "{}", job.stderr);
        assert!(job.normalized > 0);
    }
    let db = investigation::database(&case.path).unwrap();
    let count = |sql: &str| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(count("SELECT count(*) FROM events"), 13);
    assert_eq!(
        count("SELECT count(*) FROM events WHERE timestamp_utc IS NOT NULL"),
        2
    );
    assert_eq!(
        count("SELECT count(*) FROM events WHERE event_type='package_remove' AND user='sam'"),
        2
    );
    assert_eq!(
        count("SELECT count(*) FROM relationships WHERE relation='tcp_listen'"),
        2
    );
    assert_eq!(count("SELECT count(*) FROM relationships WHERE relation='firewall_block' AND target_value LIKE '%192.0.2.5 port 22'"),1);
    assert_eq!(
        count("SELECT count(*) FROM relationships WHERE relation='file_trashed'"),
        2
    );
    let id = count("SELECT id FROM events WHERE summary LIKE '%auditd:amd64%'");
    let src = investigation::event_source_record(case.path.clone(), id).unwrap();
    assert_eq!(src.fields["line"], 4);
    assert_eq!(src.fields["package"], "auditd");
    assert_eq!(src.fields["state"], "ended");
    assert_eq!(
        count("SELECT count(*) FROM sqlite_master WHERE name='detection_leads'"),
        0
    );
    let rules = root.parent().unwrap().join("rules");
    assert_eq!(
        detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
        3
    );
    assert_eq!(
        detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
        0
    );
    assert_eq!(count("SELECT count(*) FROM detection_lead_events"), 3);
    let html =
        fs::read_to_string(reports::generate_html_report(case.path, vec![], vec![], None).unwrap())
            .unwrap();
    for text in [
        "VH-LNX-009",
        "VH-LNX-010",
        "VH-LNX-011",
        "auditd",
        "/var/log/demo log",
        "0.0.0.0",
    ] {
        assert!(html.contains(text), "{text}")
    }
    assert!(!html.contains("PRIVATEARG"));
}

#[test]
fn native_journal_and_interleaved_audit_records_keep_their_source() {
    let tmp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        tmp.path().display().to_string(),
        "Linux logs".into(),
        "Training".into(),
    )
    .unwrap();
    let evidence = Path::new(&case.path).join("EVIDENCE");
    let data = include_bytes!("../tests/fixtures/journal/compact-lz4.zip");
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(data)).unwrap();
    let mut journal = Vec::new();
    std::io::copy(&mut zip.by_index(0).unwrap(), &mut journal).unwrap();
    let index = u64::from_le_bytes(journal[176..184].try_into().unwrap()) as usize;
    journal[index + 8..index + 16].fill(255);
    fs::write(evidence.join("archive.journal~"), &journal).unwrap();
    fs::write(evidence.join("audit.log.1"),r#"node=lab type=SYSCALL msg=audit(1700000001.123:8): success=yes uid=1001 exe="/tmp/confirmed"
node=lab type=EXECVE msg=audit(1700000001.123:9): argc=1
node=lab type=SYSCALL msg=audit(1700000001.123:9): success=no uid=1001 exe="/tmp/blocked"
node=lab type=SYSCALL msg=audit(1700000002.123:8): success=yes uid=1001 exe="/tmp/unconfirmed"
node=lab type=SYSCALL msg=audit(1700000003.123:8): success=yes uid=1001 exe="/tmpfoo/test"
node=lab type=EXECVE msg=audit(1700000003.123:8): argc=1
"#).unwrap();
    fs::write(evidence.join("other.journal"), "Not a journal").unwrap();
    fs::write(evidence.join("audit.log"),r#"node=lab type=SYSCALL msg=audit(1700000010.123:8): success=yes uid=1001 exe="/tmpfoo/test"
node=lab type=EXECVE msg=audit(1700000010.123:8): argc=1
node=lab type=EXECVE msg=audit(1700000001.123:8): argc=2 a1="PRIVATEARG"
"#).unwrap();
    fs::write(
        evidence.join("audit.log.bak"),
        "type=SYSCALL msg=audit(1:1): uid=2",
    )
    .unwrap();
    let inv = evidence::inventory_evidence_blocking(evidence.display().to_string()).unwrap();
    assert_eq!(inv.profile.system, platform::System::Linux);
    assert_eq!(inv.artifacts.len(), 3);
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for file in inv.artifacts {
        if file.path.ends_with("audit.log.1") {
            continue;
        }
        let job = jobs::run_parser_blocking(
            case.path.clone(),
            evidence.display().to_string(),
            file.path,
            root.join("binaries/vamparser-x86_64-pc-windows-msvc.exe")
                .display()
                .to_string(),
            file.parser,
        )
        .unwrap();
        assert_eq!(job.status, "completed", "{}", job.stderr);
        if job.parser == "linux-journal" {
            assert!(job.stderr.contains("Recovered 24"));
        }
    }
    let db = investigation::database(&case.path).unwrap();
    let count = |sql: &str| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(
        count("SELECT count(*) FROM events WHERE artifact_type='linux_journal'"),
        24
    );
    assert_eq!(
        count("SELECT count(*) FROM events WHERE artifact_type='linux_audit'"),
        5
    );
    let parser_db: String = db
        .query_row(
            "SELECT source_database FROM events WHERE path='/tmpfoo/test' LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let database = Path::new(&case.path).join("DATABASE/vamphunt.db");
    assert_eq!(
        normalize::normalize("linux-audit", Path::new(&parser_db), &database).unwrap(),
        0
    );
    assert_eq!(count("SELECT event_count FROM relationships WHERE relation='executed' AND target_value='/tmpfoo/test' AND first_seen<last_seen"),2);
    assert_eq!(
        count("SELECT count(*) FROM relationships WHERE relation='ssh_accepted'"),
        1
    );
    assert_eq!(count("SELECT count(*) FROM relationships WHERE relation='executed' AND target_value='/tmp/blocked'"),0);
    assert_eq!(count("SELECT count(*) FROM relationships WHERE relation='executed' AND target_value='/tmp/confirmed'"),1);
    let id = count(
        "SELECT id FROM events WHERE event_type='audit_exec_success' AND path='/tmp/confirmed'",
    );
    let src = investigation::event_source_record(case.path.clone(), id).unwrap();
    assert_eq!(src.fields["line_start"], 1);
    assert_eq!(src.fields["line_end"], 3);
    assert_eq!(src.fields["spans_files"], 1);
    assert_eq!(count("SELECT count(*) FROM events WHERE source_row_id='audit.log.1:1' AND path='/tmp/confirmed'"),1);
    assert_eq!(
        count("SELECT count(*) FROM events WHERE summary LIKE '%across rotations'"),
        1
    );
    assert_eq!(
        count("SELECT count(*) FROM events WHERE summary LIKE 'Recovered%'"),
        24
    );
    assert_eq!(
        fs::read(evidence.join("archive.journal~")).unwrap(),
        journal
    );
    let id = count("SELECT id FROM events WHERE event_type='ssh_accepted' LIMIT 1");
    let src = investigation::event_source_record(case.path.clone(), id).unwrap();
    assert_eq!(src.fields["account"], "alice");
    // A new case has no detection schema until the analyst starts a scan.
    assert_eq!(
        count("SELECT count(*) FROM sqlite_master WHERE name='detection_leads'"),
        0
    );
    let rules = root.parent().unwrap().join("rules");
    assert_eq!(
        detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
        3
    );
    assert_eq!(
        detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
        0
    );
    assert_eq!(count("SELECT count(*) FROM detection_lead_events"), 3);
    let html =
        fs::read_to_string(reports::generate_html_report(case.path, vec![], vec![], None).unwrap())
            .unwrap();
    for term in [
        "VH-LNX-007",
        "VH-LNX-008",
        "/tmp/confirmed",
        "Damaged journal",
        "Recovered 24 entries",
        "audit.log.1",
        "audit.log",
    ] {
        assert!(html.contains(term))
    }
    assert!(!html.contains("PRIVATEARG"));
}

#[test]
fn linux_history_and_schedules_preserve_context_without_claiming_execution() {
    let tmp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        tmp.path().display().to_string(),
        "Linux activity".into(),
        "Training".into(),
    )
    .unwrap();
    let evidence = Path::new(&case.path).join("EVIDENCE");
    for (relative, text) in [
        (
            "home/aria/.bash_history",
            "#1735689600\n/tmp/training PRIVATEARG\n#1735689660\nls /tmp/training\n",
        ),
        ("root/.zsh_history", ": 1735689600:6;pwd\n"),
        ("etc/crontab", "@daily root /usr/bin/date\n"),
        (
            "etc/cron.d/training",
            "0 8 * * * demo /var/tmp/training PRIVATEARG\n",
        ),
        ("etc/cron.d/training.bak", "@daily demo /tmp/ignored\n"),
        ("var/spool/cron/crontabs/aria", "@hourly /tmpfoo/example\n"),
        (
            "etc/systemd/system/training.service",
            "[Service]\nUser=demo\nExecStart=/usr/bin/date\n",
        ),
        (
            "etc/systemd/system/training.service.d/10-test.conf",
            "[Service]\nExecStart=\nExecStart=/dev/shm/training PRIVATEARG\n",
        ),
        (
            "etc/systemd/system/training.timer",
            "[Timer]\nOnCalendar=weekly\n",
        ),
        ("other/backup.service", "Unrelated document"),
        ("etc/unrelated.conf", "[Service]\nExecStart=/tmp/ignored\n"),
    ] {
        let file = evidence.join(relative);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, text).unwrap();
    }
    let inv = evidence::inventory_evidence_blocking(evidence.display().to_string()).unwrap();
    assert_eq!(inv.profile.system, platform::System::Linux);
    assert_eq!(inv.artifacts.len(), 8);
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let executable = root.join("binaries/vamparser-x86_64-pc-windows-msvc.exe");
    for file in inv.artifacts {
        let job = jobs::run_parser_blocking(
            case.path.clone(),
            evidence.display().to_string(),
            file.path,
            executable.display().to_string(),
            file.parser,
        )
        .unwrap();
        assert_eq!(job.status, "completed", "{}", job.stderr);
        assert!(job.normalized > 0);
    }
    let db = investigation::database(&case.path).unwrap();
    let count = |sql: &str| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(count("SELECT count(*) FROM events"), 9);
    assert_eq!(
        count("SELECT count(*) FROM events WHERE timestamp_utc IS NOT NULL"),
        3
    );
    assert_eq!(count("SELECT count(*) FROM events WHERE process IS NOT NULL OR event_type='program_execution' OR summary LIKE '%PRIVATEARG%'"),0);
    assert_eq!(count("SELECT count(*) FROM relationships WHERE relation='timer_references' AND target_value='training.service'"),1);
    assert_eq!(
        count("SELECT count(*) FROM relationships WHERE relation='history_mentions'"),
        3
    );
    let id = count(
        "SELECT id FROM events WHERE event_type='saved_command' AND summary LIKE '%/tmp/training%'",
    );
    let src = investigation::event_source_record(case.path.clone(), id).unwrap();
    assert_eq!(src.fields["command"], "/tmp/training PRIVATEARG");
    assert_eq!(src.fields["line_start"], 2);
    let rules = root.parent().unwrap().join("rules");
    assert_eq!(
        detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
        3
    );
    assert_eq!(
        detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
        0
    );
    assert_eq!(count("SELECT count(*) FROM detection_lead_events"), 3);
    assert_eq!(
        count("SELECT count(*) FROM detection_leads WHERE raw LIKE '%PRIVATEARG%'"),
        0
    );
    let html =
        fs::read_to_string(reports::generate_html_report(case.path, vec![], vec![], None).unwrap())
            .unwrap();
    for id in ["VH-LNX-004", "VH-LNX-005", "VH-LNX-006"] {
        assert!(html.contains(id))
    }
    assert!(!html.contains("PRIVATEARG"));
}

#[test]
fn linux_artifacts_reach_explorer_connections_and_report() {
    let tmp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        tmp.path().display().to_string(),
        "Linux history".into(),
        "Training".into(),
    )
    .unwrap();
    let evidence = Path::new(&case.path).join("EVIDENCE");
    fs::create_dir_all(evidence.join("etc")).unwrap();
    fs::create_dir_all(evidence.join("var/log")).unwrap();
    for (file,body) in [
        ("etc/os-release","ID=debian\nPRETTY_NAME=\"Debian Linux\""),
        ("etc/passwd","root:x:0:0::/root:/bin/bash\nrecovery:SECRET:0:0::/srv:/bin/sh"),
        ("etc/hostname","node-a\n"),
        ("etc/group","sudo:x:27:alice,bob"),
        ("etc/shadow","unparsed"),
        ("var/log/auth.log.bak","unrelated"),
        ("var/log/auth.log.1","Dec  2 10:00:01 node-a sshd[1]: Accepted password for root from 192.0.2.7 port 2299 ssh2\n"),
        ("journal.jsonl",r#"{"__REALTIME_TIMESTAMP":"1735689600123456","_HOSTNAME":"node-a","_COMM":"sudo","MESSAGE":"alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/echo SECRET"}"#),
    ]{fs::write(evidence.join(file),body).unwrap()}
    // Only one series has three previous failures for the same host, account
    // and address with precise dates in the ten-minute window.
    let mut text = String::new();
    for (name, failures, minute) in [("alice", 3, 9), ("late", 3, 11), ("other", 2, 1)] {
        for second in 0..failures {
            text.push_str(&format!("2026-12-01T10:00:0{second}Z node-a sshd[4]: Failed password for {name} from 192.0.2.7 port 2300 ssh2\n"));
        }
        for (host, ip) in [("node-b", "192.0.2.7"), ("node-a", "192.0.2.8")] {
            text.push_str(&format!("2026-12-01T10:00:04Z {host} sshd[5]: Failed password for {name} from {ip} port 2300 ssh2\n"));
        }
        for second in [5, 6] {
            text.push_str(&format!("2026-12-01T10:{minute:02}:0{second}Z node-a sshd[6]: Accepted password for {name} from 192.0.2.7 port 2300 ssh2\n"));
        }
    }
    for action in ["Failed", "Failed", "Failed", "Accepted"] {
        text.push_str(&format!("Dec  1 10:10:00 node-a sshd[3]: {action} password for local from 192.0.2.7 port 2344\n"));
    }
    fs::write(evidence.join("var/log/secure-20261201"), text).unwrap();
    let inv = evidence::inventory_evidence_blocking(evidence.display().to_string()).unwrap();
    assert_eq!(inv.profile.system, platform::System::Linux);
    assert_eq!(inv.artifacts.len(), 7);
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let executable = root.join("binaries/vamparser-x86_64-pc-windows-msvc.exe");
    for file in inv.artifacts {
        let job = jobs::run_parser_blocking(
            case.path.clone(),
            evidence.display().to_string(),
            file.path,
            executable.display().to_string(),
            file.parser,
        )
        .unwrap();
        assert_eq!(job.status, "completed", "{}", job.stderr);
        assert!(job.normalized > 0);
    }
    let db = investigation::database(&case.path).unwrap();
    let num = |sql: &str| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(
        num("SELECT count(*) FROM relationships WHERE relation='listed_member'"),
        2
    );
    assert_eq!(
        num("SELECT count(*) FROM relationships WHERE relation='logged_on'"),
        0
    );
    assert_eq!(num("SELECT count(*) FROM events WHERE artifact_type='linux_auth' AND timestamp_utc IS NULL"),5);
    assert_eq!(
        num("SELECT count(*) FROM events WHERE summary LIKE '%SECRET%'"),
        0
    );
    let rows = investigation::timeline_events(case.path.clone(), "192.0.2.7".into(), 100).unwrap();
    assert!(!rows.is_empty());
    let record = investigation::event_source_record(case.path.clone(), rows[0].id).unwrap();
    assert_eq!(record.fields["remote_ip"], "192.0.2.7");
    let rules = root.parent().unwrap().join("rules");
    assert_eq!(
        detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
        3
    );
    assert_eq!(
        detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
        0
    );
    assert_eq!(num("SELECT count(*) FROM detection_lead_events d JOIN detection_leads l ON l.id=d.lead_id WHERE rule_id='VH-LNX-003'"),4);
    let html =
        fs::read_to_string(reports::generate_html_report(case.path, vec![], vec![], None).unwrap())
            .unwrap();
    assert!(
        html.contains("VH-LNX-001") && html.contains("VH-LNX-002") && html.contains("VH-LNX-003")
    );
    assert!(!html.contains("SECRET"));
}

#[test]
fn evidence_context_is_persistent_scoped_and_auditable() {
    let tmp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        tmp.path().display().to_string(),
        "Clock review".into(),
        "Analyst".into(),
    )
    .unwrap();
    let root = Path::new(&case.path);
    let evidence = root.join("EVIDENCE");
    let base = evidence.display().to_string();
    let mut lines = String::new();
    let mut exported = String::new();
    for i in 0..4 {
        let decision = if i == 3 { "Accepted" } else { "Failed" };
        let msg = format!(
            "{decision} password for mira from 192.0.2.25 port {} ssh2",
            5200 + i
        );
        lines += &format!("Jan  1 03:0{i}:00 lab sshd[{}]: {msg}\n", 3200 + i);
        exported += &format!(
            "{}\n",
            serde_json::json!({"__REALTIME_TIMESTAMP":format!("{}000000",1735689600+60*i),"_HOSTNAME":"lab","_PID":(3200+i).to_string(),"_COMM":"sshd","MESSAGE":msg})
        );
    }
    for (f,s) in [
        ("A/var/log/auth.log",lines.as_str()),("A/var/log/journal.jsonl",exported.as_str()),
        ("A/etc/timezone","Asia/Riyadh\n"),("A/proc/cpuinfo","Byte order : Big Endian\n"),
        ("A/etc/hosts","192.0.2.1 lab\n"),
        ("A/proc/net/tcp","sl local_address rem_address st\n0: C0000201:0050 C6336402:01BB 01 0:0 0:0 0 1000 0 517\n"),
        ("A/var/log/dpkg.log","2025-01-01 03:02:15 install demo <none> 1\n"),
        ("B/var/log/dpkg.log","2025-01-01 03:02:15 install another <none> 1\n"),
        ("B/proc/net/tcp","sl local_address rem_address st\n0: C0000201:0050 C6336402:01BB 01 0:0 0:0 0 1000 0 521\n")
    ]{
        let p=evidence.join(f);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p,s).unwrap();
    }
    let inv = evidence::inventory_evidence_blocking(base.clone()).unwrap();
    assert_eq!(inv.linux_context.len(), 2);
    let a = &inv.linux_context[0];
    assert_eq!(a.time_status, "Confirmed");
    assert_eq!(a.matches, 4);
    assert_eq!(a.order_status, "Confirmed");
    assert_eq!(a.byte_order.as_deref(), Some("big"));
    assert_eq!(inv.linux_context[1].time_status, "Unknown");
    evidence::save_inventory(&case.path, &base, &inv).unwrap();
    let saved = evidence::restore_evidence_blocking(case.path.clone())
        .unwrap()
        .unwrap()
        .inventory
        .unwrap();
    assert_eq!(saved.linux_context[0].digest, a.digest);
    let app = Path::new(env!("CARGO_MANIFEST_DIR"));
    let parser = app.join("binaries/vamparser-x86_64-pc-windows-msvc.exe");
    for item in saved
        .artifacts
        .into_iter()
        .filter(|f| !f.path.ends_with("jsonl"))
    {
        let run = jobs::run_parser_blocking(
            case.path.clone(),
            base.clone(),
            item.path,
            parser.display().to_string(),
            item.parser,
        )
        .unwrap();
        assert_eq!(run.status, "completed", "{}", run.stderr);
    }
    let db = investigation::database(&case.path).unwrap();
    let count = |sql: &str| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(count("SELECT sum(corrected) FROM linux_context"), 5);
    assert_eq!(count("SELECT count(*) FROM events WHERE event_type='package_install' AND timestamp_utc LIKE '2025-01-01 00:02:15%' AND summary LIKE '%Confirmed host timezone%'"),1);
    assert_eq!(count("SELECT count(*) FROM events WHERE event_type='package_install' AND timestamp_utc IS NULL"),1);
    assert_eq!(count("SELECT count(*) FROM events WHERE event_type='tcp_established' AND summary LIKE '%address unresolved%'"),1);
    assert_eq!(count("SELECT count(*) FROM events WHERE event_type='tcp_established' AND summary LIKE '%198.51.100.2%'"),1);
    assert_eq!(count("SELECT count(*) FROM relationships WHERE relation='tcp_established' AND target_value LIKE '%198.51.100.2%'"),1);
    let src = investigation::event_source_record(
        case.path.clone(),
        count("SELECT id FROM events WHERE event_type='ssh_accepted'"),
    )
    .unwrap();
    assert_eq!(src.fields["time_basis"], "Matched dated event");
    assert_eq!(src.fields["original_time"], "Jan  1 03:03:00");
    assert_eq!(
        count("SELECT count(*) FROM sqlite_master WHERE name='detection_leads'"),
        0
    );
    assert_eq!(
        detections::run_correlation_scan_at_root(&app.parent().unwrap().join("rules"), &case.path)
            .unwrap(),
        1
    );
    assert_eq!(count("SELECT count(*) FROM detection_lead_events"), 4);
    let html = fs::read_to_string(
        reports::generate_html_report(case.path.clone(), vec![], vec![], None).unwrap(),
    )
    .unwrap();
    for term in [
        "Asia/Riyadh",
        "Confirmed",
        "Big-endian",
        "var/log/journal.jsonl",
        "5 additional UTC timestamps",
        a.digest.as_str(),
    ] {
        assert!(html.contains(term), "{term}")
    }
    fs::write(
        root.join("AUDIT")
            .join(format!("linux-context-{}.json", a.digest)),
        b"{}",
    )
    .unwrap();
    let canonical = evidence.canonicalize().unwrap();
    assert!(linux_context::for_job(
        &root.canonicalize().unwrap(),
        &canonical,
        &canonical.join("A/var/log/auth.log"),
        "linux-auth"
    )
    .is_err());
}

#[test]
fn linux_session_process_and_access_evidence_reaches_the_report() {
    let tmp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        tmp.path().display().to_string(),
        "Session review".into(),
        "Examiner".into(),
    )
    .unwrap();
    let evidence = Path::new(&case.path).join("EVIDENCE");
    let write = |name: &str, data: &[u8]| {
        let path = evidence.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    };
    let row = |t: u32| {
        let mut data = vec![0u8; 384];
        data[0] = 7;
        data[4] = 13;
        data[8..13].copy_from_slice(b"pts/2");
        data[44..48].copy_from_slice(b"mira");
        data[340..344].copy_from_slice(&(1735689600 + t).to_le_bytes());
        data[348..352].copy_from_slice(&[192, 0, 2, 18]);
        data
    };
    write("A/var/log/wtmp", &row(100));
    write("A/var/log/btmp", &[row(1), row(10), row(25)].concat());
    write("B/var/log/wtmp", &row(100));
    write("B/var/log/btmp", &[row(1), row(1), row(25)].concat());
    write("A/etc/hostname", b"host-a\n");
    write("A/proc/1/status", b"Name:\tinit\nPid:\t1\nPPid:\t0\n");
    write(
        "A/proc/12/status",
        b"Name:\tworker\nPid:\t12\nPPid:\t1\nUid:\t1000 1000 1000 1000\n",
    );
    write("A/proc/12/fd/7", b"socket:[992]\n");
    write("A/proc/12/exe", b"/tmp/worker\n");
    write("A/proc/12/cmdline", b"SECRET_ARGUMENT");
    write("A/proc/net/tcp",b"sl local_address rem_address st\n0: 0100007F:1234 126433C6:01BB 01 0:0 0:0 0 1000 0 992\n");
    write("B/proc/12/status", b"Name:\tother\nPid:\t12\nPPid:\t1\n");
    write("B/proc/12/fd/7", b"socket:[992]\n");
    write("A/root/.ssh/authorized_keys",b"command=\"SECRET_ARGUMENT\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB\n");
    write(
        "A/etc/sudoers.d/review",
        b"%lab ALL=(ALL:ALL) NOPASSWD: ALL\nmira ALL=(root) PASSWD: ALL\n",
    );
    write(
        "A/home/mira/.bashrc",
        b"source /tmp/notes.sh SECRET_ARGUMENT\n",
    );
    let base = evidence.display().to_string();
    let inv = evidence::inventory_evidence_blocking(base.clone()).unwrap();
    assert_eq!(inv.linux_context.len(), 2);
    assert_eq!(inv.detected["Linux process snapshot"], 2);
    assert_eq!(inv.artifacts.len(), 11);
    evidence::save_inventory(&case.path, &base, &inv).unwrap();
    let app = Path::new(env!("CARGO_MANIFEST_DIR"));
    let parser = app.join("binaries/vamparser-x86_64-pc-windows-msvc.exe");
    let saved = evidence::restore_evidence_blocking(case.path.clone())
        .unwrap()
        .unwrap()
        .inventory
        .unwrap();
    for item in saved.artifacts {
        let run = jobs::run_parser_blocking(
            case.path.clone(),
            base.clone(),
            item.path,
            parser.display().to_string(),
            item.parser,
        )
        .unwrap();
        assert_eq!(run.status, "completed", "{}", run.stderr);
    }
    let db = investigation::database(&case.path).unwrap();
    let count = |q: &str| db.query_row(q, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(count("SELECT count(*) FROM events WHERE event_type='socket_holder' AND process='worker' AND host='host-a' AND summary LIKE '%198.51.100.18%'"),1);
    assert_eq!(
        count("SELECT count(*) FROM events WHERE event_type='socket_holder'"),
        1
    );
    assert_eq!(
        count("SELECT count(*) FROM relationships WHERE relation='parent_of'"),
        1
    );
    assert_eq!(
        count("SELECT count(*) FROM relationships WHERE relation='holds_socket'"),
        1
    );
    let src = investigation::event_source_record(
        case.path.clone(),
        count("SELECT id FROM events WHERE event_type='socket_holder'"),
    )
    .unwrap();
    assert_eq!(src.fields["inode"], "992");
    assert_eq!(
        count("SELECT count(*) FROM sqlite_master WHERE name='detection_leads'"),
        0
    );
    let rules = app.parent().unwrap().join("rules");
    assert_eq!(
        detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
        5
    );
    assert_eq!(count("SELECT count(*) FROM detection_lead_events"), 9);
    assert_eq!(
        count("SELECT count(*) FROM detection_leads WHERE rule_id='VH-LNX-012'"),
        1
    );
    detections::run_correlation_scan_at_root(&rules, &case.path).unwrap();
    assert_eq!(count("SELECT count(*) FROM detection_leads"), 5);
    let html = fs::read_to_string(
        reports::generate_html_report(case.path.clone(), vec![], vec![], None).unwrap(),
    )
    .unwrap();
    for part in [
        "VH-LNX-012",
        "VH-LNX-013",
        "VH-LNX-014",
        "VH-LNX-015",
        "VH-LNX-016",
        "/tmp/worker",
        "192.0.2.18",
        "NOPASSWD",
        "SHA256:RXm",
    ] {
        assert!(html.contains(part), "{part}");
    }
    assert!(!html.contains("SECRET_ARGUMENT"));
    assert!(!html.contains("AAAAC3NzaC1l"));
}

#[test]
fn linux_container_evidence_links_only_within_a_collection() {
    let tmp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        tmp.path().display().to_string(),
        "Containers".into(),
        "Training".into(),
    )
    .unwrap();
    let evidence = Path::new(&case.path).join("EVIDENCE");
    let write = |name: &str, data: &str| {
        let path = evidence.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    };
    let id = "a".repeat(64);
    let dir = format!("A/var/lib/docker/containers/{id}");
    for (host, worker) in [("A", "web"), ("B", "unrelated")] {
        write(&format!("{host}/etc/hostname"), "linux-lab\n");
        write(
            &format!("{host}/proc/12/status"),
            &format!("Name:\t{worker}\nPid:\t12\nPPid:\t1\n"),
        );
        write(
            &format!("{host}/proc/12/cgroup"),
            &format!("0::/system.slice/docker-{id}.scope\n"),
        );
    }
    write(&format!("{dir}/config.v2.json"),&serde_json::json!({"ID":id,"Name":"/demo","Config":{"Image":"demo:1","Env":["PRIVATE_ENV"]},"State":{"Running":true}}).to_string());
    write(
        &format!("{dir}/hostconfig.json"),
        r#"{"Privileged":true,"Binds":["/:/host:rw","/:/read:ro","/var/run/docker.sock:/api:ro"]}"#,
    );
    write(
        &format!("{dir}/{id}-json.log"),
        r#"{"log":"job done\n","stream":"stdout","time":"2026-02-01T14:12:30.123456789Z"}"#,
    );
    write(
        "A/var/log/pods/lab_test_f-1/worker/0.log.20260201-142010",
        "2026-02-01T14:12:31Z stderr P retry\n",
    );
    write("A/etc/ld.so.preload", "/tmp/library.so\n/lib/test.so\n");
    write(
        "A/etc/xdg/autostart/demo.desktop",
        "[Desktop Entry]\nType=Application\nExec=/tmp/demo PRIVATE_ARG\n",
    );
    write(
        "A/home/lee/.config/autostart/off.desktop",
        "[Desktop Entry]\nType=Application\nHidden=true\nExec=/tmp/disabled\n",
    );
    write("A/etc/modules-load.d/test.conf", "bridge\n");
    write("A/proc/modules", "bridge 12 0 - Live 0x0\n");
    write(
        "A/random/worker/0.log",
        "2026-02-01T14:12:31Z stderr F unrelated",
    );
    let base = evidence.display().to_string();
    let inv = evidence::inventory_evidence_blocking(base.clone()).unwrap();
    assert_eq!(inv.linux_context.len(), 2);
    assert_eq!(inv.artifacts.len(), 13, "{:?}", inv.detected);
    evidence::save_inventory(&case.path, &base, &inv).unwrap();
    let app = Path::new(env!("CARGO_MANIFEST_DIR"));
    let parser = app.join("binaries/vamparser-x86_64-pc-windows-msvc.exe");
    for item in inv.artifacts {
        let run = jobs::run_parser_blocking(
            case.path.clone(),
            base.clone(),
            item.path,
            parser.display().to_string(),
            item.parser,
        )
        .unwrap();
        assert_eq!(run.status, "completed", "{}", run.stderr);
    }
    let db = investigation::database(&case.path).unwrap();
    let count = |q: &str| db.query_row(q, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(count("SELECT count(*) FROM events WHERE event_type='docker_log' AND host='linux-lab' AND summary LIKE '%job done%'"),1);
    assert_eq!(count("SELECT count(*) FROM events WHERE event_type='cri_log' AND summary LIKE '%lab/test/worker%partial%'"),1);
    assert_eq!(
        count(
            "SELECT count(*) FROM events WHERE event_type IN ('module_snapshot','module_config')"
        ),
        2
    );
    assert_eq!(count("SELECT count(*) FROM relationships p JOIN relationships c ON p.target_value=c.source_value AND c.relation='configured_image' WHERE p.relation='cgroup_member'"),1);
    let src = investigation::event_source_record(
        case.path.clone(),
        count("SELECT id FROM events WHERE event_type='docker_log'"),
    )
    .unwrap();
    assert_eq!(
        src.fields["original_time"],
        "2026-02-01T14:12:30.123456789Z"
    );
    assert_eq!(
        count("SELECT count(*) FROM sqlite_master WHERE name='detection_leads'"),
        0
    );
    assert_eq!(count("SELECT count(*) FROM entities WHERE entity_type='host' AND normalized_value='linux-lab' AND event_count=(SELECT count(*) FROM events WHERE host='linux-lab')"),1);
    let rules = app.parent().unwrap().join("rules");
    assert_eq!(
        detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
        5
    );
    assert_eq!(count("SELECT count(*) FROM detection_lead_events"), 7);
    detections::run_correlation_scan_at_root(&rules, &case.path).unwrap();
    assert_eq!(count("SELECT count(*) FROM detection_leads"), 5);
    let html = fs::read_to_string(
        reports::generate_html_report(case.path.clone(), vec![], vec![], None).unwrap(),
    )
    .unwrap();
    for part in [
        "VH-LNX-017",
        "VH-LNX-018",
        "VH-LNX-019",
        "VH-LNX-020",
        "VH-LNX-021",
        "/tmp/library.so",
        "/var/run/docker.sock",
        "/tmp/demo",
        "web",
        &id,
    ] {
        assert!(html.contains(part), "{part}");
    }
    for excluded in ["PRIVATE_ENV", "PRIVATE_ARG", "/tmp/disabled", "unrelated"] {
        assert!(!html.contains(excluded), "{excluded}");
    }
}

#[test]
fn recovery_compares_structured_identities_without_promoting_guesses() {
    let tmp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        tmp.path().display().to_string(),
        "Recovery".into(),
        "Examiner".into(),
    )
    .unwrap();
    let root = Path::new(&case.path).join("EVIDENCE");
    let base = root.display().to_string();
    let write = |name: &str, s: &str| {
        let file = root.join(name);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, s).unwrap();
    };
    let id = "6".repeat(64);
    let pod_id = "7".repeat(64);
    let body = "2026-12-14T00:00:00Z stdout P split\n2026-12-14T00:00:01Z stdout F  workload\n";
    write("A/etc/hostname", "training\n");
    write(
        "A/docker-inspect.json",
        &format!(
            r#"[{{"Id":"{id}","Config":{{"Image":"sample"}},"HostConfig":{{"Privileged":true}}}},{{"Config":{{"Image":"unknown"}},"HostConfig":{{"Privileged":true}}}},{{"Config":"#
        ),
    );
    write(
        "A/var/log/journal.jsonl",
        &format!(
            r#"{{"__REALTIME_TIMESTAMP":"1770000000123456","_HOSTNAME":"training","CONTAINER_ID_FULL":"{id}","IMAGE_NAME":"sample","MESSAGE":"PRIVATE_BODY"}}"#
        ),
    );
    let local = root.join(format!(
        "A/var/lib/docker/containers/{id}/local-logs/container.log"
    ));
    fs::create_dir_all(local.parent().unwrap()).unwrap();
    let payload = b"\x0a\x06stdout\x10\x01\x1a\x03job";
    let len = (payload.len() as u32).to_be_bytes();
    fs::write(local, [len.as_slice(), payload, len.as_slice()].concat()).unwrap();
    write("A/var/log/pods/qa_www_123/api/0.log", body);
    write(
        &format!("A/var/log/containers/www_qa_api-{pod_id}.log"),
        body,
    );
    write(&format!("B/var/log/containers/www_qa_api-{id}.log"), body);
    write(
        &format!("B/var/lib/containers/storage/overlay-containers/{id}/userdata/ctr.log"),
        "unknown stdout F readable\n",
    );
    let app = Path::new(env!("CARGO_MANIFEST_DIR"));
    let parser = app.join("binaries/vamparser-x86_64-pc-windows-msvc.exe");
    let run = |filter: Option<&str>| {
        let inv = evidence::inventory_evidence_blocking(base.clone()).unwrap();
        evidence::save_inventory(&case.path, &base, &inv).unwrap();
        for a in inv.artifacts {
            if filter.is_some_and(|s| !a.path.contains(s)) {
                continue;
            }
            let job = jobs::run_parser_blocking(
                case.path.clone(),
                base.clone(),
                a.path,
                parser.display().to_string(),
                a.parser,
            )
            .unwrap();
            assert_eq!(job.status, "completed", "{}", job.stderr);
        }
    };
    run(None);
    let db = investigation::database(&case.path).unwrap();
    let count = |q: &str| db.query_row(q, [], |r| r.get::<_, i64>(0)).unwrap();
    let inspect = |q: &str| {
        investigation::event_source_record(case.path.clone(), count(q))
            .unwrap()
            .fields
    };
    assert_eq!(
        count("SELECT count(*) FROM events WHERE event_type='docker_container'"),
        2
    );
    assert_eq!(count("SELECT count(*) FROM events WHERE event_type='podman_log' AND timestamp_utc IS NULL AND summary LIKE '%readable%'"),1);
    let local = inspect("SELECT id FROM events WHERE event_type='docker_local_log'");
    assert_eq!(local["expanded_offset"], 0);
    assert_eq!(local["message"], "job");
    let isolated = inspect("SELECT id FROM events WHERE event_type='podman_log'");
    assert_eq!(isolated["identity_confidence"], "Inferred");
    let journal = inspect("SELECT id FROM events WHERE event_type='container_journal'");
    assert_eq!(journal["identity_confidence"], "Confirmed");
    assert!(journal["identity_checks"]
        .as_str()
        .unwrap()
        .contains("Docker settings"));
    let unknown = inspect(
        "SELECT id FROM events WHERE event_type='docker_container' AND summary LIKE '%unknown ID%'",
    );
    assert_eq!(unknown["identity_confidence"], "Unresolved");
    let q="SELECT id FROM events WHERE event_type='cri_log' AND summary LIKE '%split workload%' AND path LIKE '%pods%'";
    let fields = inspect(q);
    assert_eq!(fields["inferred_id"], pod_id);
    assert_eq!(fields["message"], " workload");
    assert_eq!(fields["source_lines"], "1, 2");
    let rules = app.parent().unwrap().join("rules");
    assert_eq!(
        detections::run_correlation_scan_at_root(&rules, &case.path).unwrap(),
        1
    );
    let html = fs::read_to_string(
        reports::generate_html_report(case.path.clone(), vec![], vec![], None).unwrap(),
    )
    .unwrap();
    for word in [
        "Container recovery",
        "Confirmed",
        "System journal",
        "damaged export tail",
        "unknown timestamps",
        "reassembled messages",
    ] {
        assert!(html.contains(word), "{word}");
    }
    assert!(!html.contains("PRIVATE_BODY"));
    let other = "8".repeat(64);
    write(
        &format!("A/var/log/containers/www_qa_api-{other}.log"),
        body,
    );
    run(Some(&other));
    let changed = inspect(q);
    assert!(!changed.contains_key("inferred_id"));
    assert_eq!(changed["identity_confidence"], "Unresolved");
}

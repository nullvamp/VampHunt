use super::*;
use std::collections::VecDeque;

#[cfg(test)]
#[test]
fn journal_ssh_retries_must_share_a_boot_and_machine() {
    let pack: CorrelationPack = serde_json::from_str(super::super::CORRELATION_PACK).unwrap();
    let path = Path::new("training.db");
    let case = Connection::open_in_memory().unwrap();
    super::super::ensure_detection_schema(&case).unwrap();
    case.execute_batch("CREATE TABLE events(id INTEGER PRIMARY KEY,source_database TEXT,source_table TEXT,source_sql_rowid INTEGER)").unwrap();
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE linux_journal(entry_no INTEGER PRIMARY KEY,host TEXT,account TEXT,remote_ip TEXT,time_utc TEXT,
        original_time TEXT,method TEXT,kind TEXT,source_path TEXT,machine_id TEXT,boot_id TEXT,invalid_user INTEGER)").unwrap();
    for i in 1..=4 {
        let kind = if i == 4 { "ssh_accepted" } else { "ssh_failed" };
        db.execute("INSERT INTO linux_journal VALUES(?1,'demo','sam','192.0.2.1',?2,'123','password',?3,'demo.journal','alpha','first',0)",
            params![i,format!("2026-01-01 00:00:0{i}.000000 UTC"),kind]).unwrap();
        case.execute(
            "INSERT INTO events VALUES(?1,'training.db','linux_journal',?1)",
            [i],
        )
        .unwrap();
    }
    let scan = || auth(path, &db, &case, &pack, true).unwrap();
    db.execute(
        "UPDATE linux_journal SET boot_id='second' WHERE entry_no=4",
        [],
    )
    .unwrap();
    assert_eq!(scan(), 0);
    db.execute(
        "UPDATE linux_journal SET boot_id='first',machine_id='beta' WHERE entry_no=4",
        [],
    )
    .unwrap();
    assert_eq!(scan(), 0);
    db.execute("UPDATE linux_journal SET machine_id='alpha'", [])
        .unwrap();
    assert_eq!(scan(), 1);
    assert_eq!(
        case.query_row("SELECT count(*) FROM detection_lead_events", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        4
    );
}

pub(super) fn observations(
    path: &Path,
    db: &Connection,
    case: &Connection,
    pack: &CorrelationPack,
    parser: &str,
) -> Result<usize, String> {
    let (kind,table,sql)=match parser {
        "linux-packages"=>("linux_logging_removal","linux_packages",
            "SELECT rowid,package,manager||' '||action||' '||package||coalesce(':'||architecture,''),source_path,line,
                json_object('source_path',source_path,'line',line,'manager',manager,'package',package,'action',action,
                'architecture',architecture,'old_version',old_version,'account',account,'original_time',original_time,
                'time_utc',time_utc,'transaction_line',transaction_line,'state',state,'end_time',end_time)
             FROM linux_packages WHERE action IN ('remove','purge') AND state IN ('recorded','ended') ORDER BY rowid"),
        "linux-network"=>("linux_wildcard_listener","linux_network",
            "SELECT rowid,CAST(src_port AS TEXT),protocol||' '||src_address||' port '||src_port,source_path,line,
                json_object('source_path',source_path,'line',line,'protocol',protocol,'local_address',src_address,
                'local_port',src_port,'state',state,'uid',uid,'inode',inode)
             FROM linux_network WHERE kind='tcp_listen' AND state='LISTEN' AND src_address IN ('0.0.0.0','::')
             AND dst_address IN ('0.0.0.0','::') AND dst_port=0 ORDER BY rowid"),
        "linux-files"=>("linux_trash_system_path","linux_files",
            "SELECT rowid,path,path,source_path,line,json_object('source_path',source_path,'line',line,'original_path',path,
                'profile',account,'original_time',original_time,'time_utc',time_utc)
             FROM linux_files WHERE kind='file_trashed' AND path LIKE '/%' ORDER BY rowid"),
        _=>return Ok(0),
    };
    let Some(r) = rule(pack, kind) else {
        return Ok(0);
    };
    if !table_exists(db, table) {
        return Ok(0);
    }
    let mut stmt = db.prepare(sql).map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, String>(5)?,
            ))
        })
        .map_err(|e| e.to_string())?;
    let (mut added, mut matched) = (0, 0);
    for row in rows {
        let (id, key, label, file, line, detail) = row.map_err(|e| e.to_string())?;
        let applies = match parser {
            "linux-packages" => r.file_names.contains(&key),
            "linux-network" => r.markers.contains(&key),
            _ => {
                r.path_markers
                    .iter()
                    .any(|p| !p.is_empty() && key.starts_with(p))
                    && !key.split('/').any(|part| part == "..")
            }
        };
        if !applies {
            continue;
        }
        let link = source(path, table, id);
        if source_event_id(case, &link).is_none() {
            continue;
        }
        added += insert_source_lead(
            case,
            r,
            &format!("{label} · {file} · line {line}"),
            serde_json::from_str(&detail).map_err(|e| e.to_string())?,
            &[link],
            &[],
        )?;
        matched += 1;
        if matched == MAX_LEADS_PER_RULE {
            break;
        }
    }
    Ok(added)
}

pub(super) fn activity(
    path: &Path,
    db: &Connection,
    case: &Connection,
    pack: &CorrelationPack,
    parser: &str,
) -> Result<usize, String> {
    let kind = match parser {
        "linux-history" => "linux_history_temporary",
        "linux-cron" => "linux_cron_temporary",
        "linux-unit" => "linux_service_temporary",
        _ => return Ok(0),
    };
    let Some(r) = rule(pack, kind) else {
        return Ok(0);
    };
    if !table_exists(db, "linux_activity") {
        return Ok(0);
    }
    // Never put command arguments in an automatic lead or its HTML summary.
    let mut stmt = db
        .prepare(
            "SELECT rowid,program,source_path,json_object(
        'source_path',source_path,'line_start',line_start,'line_end',line_end,'kind',kind,
        'scope',scope,'account',account,'program',program,'shell',shell,'saved_utc',time_utc,
        'unit',unit_name,'directive',directive,'schedule',schedule)
        FROM linux_activity WHERE complete=1 AND program LIKE '/%' ORDER BY line_start",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })
        .map_err(|e| e.to_string())?;
    let (mut added, mut matched) = (0, 0);
    for row in rows {
        let (line, program, file, detail) = row.map_err(|e| e.to_string())?;
        if !r
            .path_markers
            .iter()
            .any(|p| !p.is_empty() && program.starts_with(p))
            || program.split('/').any(|part| part == "..")
        {
            continue;
        }
        let link = source(path, "linux_activity", line);
        if source_event_id(case, &link).is_none() {
            continue;
        }
        added += insert_source_lead(
            case,
            r,
            &format!("{program} · {file} · line {line}"),
            serde_json::from_str(&detail).map_err(|e| e.to_string())?,
            &[link],
            &[],
        )?;
        matched += 1;
        if matched == MAX_LEADS_PER_RULE {
            break;
        }
    }
    Ok(added)
}

pub(super) fn system(
    path: &Path,
    db: &Connection,
    case: &Connection,
    pack: &CorrelationPack,
) -> Result<usize, String> {
    let Some(r) = rule(pack, "linux_uid_zero") else {
        return Ok(0);
    };
    if !table_exists(db, "linux_system") {
        return Ok(0);
    }
    let mut sql = db
        .prepare(
            "SELECT rowid,account,gid,home,shell,source_path FROM linux_system
        WHERE kind='local_account' AND uid=0 AND account<>'root' ORDER BY line",
        )
        .map_err(|e| e.to_string())?;
    let rows = sql
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
            ))
        })
        .map_err(|e| e.to_string())?;
    let mut added = 0;
    for row in rows.take(MAX_LEADS_PER_RULE) {
        let (line, account, gid, home, shell, file) = row.map_err(|e| e.to_string())?;
        let link = source(path, "linux_system", line);
        if source_event_id(case, &link).is_none() {
            continue;
        }
        added += insert_source_lead(
            case,
            r,
            &format!("{account} · UID 0 · {file} · line {line}"),
            json!({"account":account,"uid":0,"gid":gid,"home":home,"shell":shell,"file":file,"line":line}),
            &[link],
            &[],
        )?;
    }
    Ok(added)
}

pub(super) fn logs(
    path: &Path,
    db: &Connection,
    case: &Connection,
    pack: &CorrelationPack,
    journal: bool,
) -> Result<usize, String> {
    // Keep messages and arbitrary argument strings out of leads and reports.
    let (kind, table, query, detail_query) = if journal {
        (
            "linux_journal_critical",
            "linux_journal",
            "SELECT entry_no,coalesce(unit,process,host,'Journal'),source_path,entry_no
            FROM linux_journal WHERE priority BETWEEN 0 AND 2 ORDER BY entry_no",
            "SELECT json_object('entry',entry_no,'sequence',seqnum,'host',host,'boot_id',boot_id,
                'machine_id',machine_id,'unit',unit,'process',process,'pid',pid,'priority',priority,
                'time_utc',time_utc,'source_path',source_path)
            FROM linux_journal WHERE entry_no=?1",
        )
    } else {
        ("linux_audit_temp_exec","linux_audit",
            "SELECT rowid,executable,source_path,line_start
            FROM linux_audit WHERE kind='audit_exec_success' AND result='success' AND executable LIKE '/%' ORDER BY rowid",
            "SELECT json_object('audit_serial',serial,'host',host,
                'time_utc',time_utc,'uid',uid,'login_uid',auid,'pid',pid,'parent_pid',ppid,
                'executable',executable,'working_directory',cwd,'result',result,'record_types',record_types,
                'source_path',source_path,'lines',json((SELECT json_group_array(
                    coalesce(json_extract(value,'$.file')||' · ','')||'line '||json_extract(value,'$.line')) FROM json_each(records))))
            FROM linux_audit WHERE rowid=?1")
    };
    let Some(r) = rule(pack, kind) else {
        return Ok(0);
    };
    if !table_exists(db, table) {
        return Ok(0);
    }
    let mut stmt = db.prepare(query).map_err(|e| e.to_string())?;
    // Read the grouped records only for events that match the rule.
    let mut detail = db.prepare(detail_query).map_err(|e| e.to_string())?;
    let recovered = journal
        && table_exists(db, "journal_recovery")
        && db
            .query_row("SELECT EXISTS(SELECT 1 FROM journal_recovery)", [], |r| {
                r.get::<_, bool>(0)
            })
            .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })
        .map_err(|e| e.to_string())?;
    let (mut added, mut matched) = (0, 0);
    for row in rows {
        let (id, label, file, local_line) = row.map_err(|e| e.to_string())?;
        if !journal
            && (!r
                .path_markers
                .iter()
                .any(|m| !m.is_empty() && label.starts_with(m))
                || label.split('/').any(|s| s == ".."))
        {
            continue;
        }
        let link = source(path, table, id);
        if source_event_id(case, &link).is_none() {
            continue;
        }
        let location = if journal { "entry" } else { "line" };
        let details: String = detail
            .query_row([id], |row| row.get(0))
            .map_err(|e| e.to_string())?;
        let file = crate::paths::readable(&file);
        let mut evidence: serde_json::Value =
            serde_json::from_str(&details).map_err(|e| e.to_string())?;
        if recovered {
            evidence["recovered_from_damaged_journal"] = json!(true);
            evidence["source_offset"] = json!(db
                .query_row(
                    "SELECT source_offset FROM linux_journal WHERE entry_no=?1",
                    [id],
                    |r| r.get::<_, i64>(0)
                )
                .map_err(|e| e.to_string())?);
        }
        added += insert_source_lead(
            case,
            r,
            &format!("{label} · {file} · {location} {local_line}"),
            evidence,
            &[link],
            &[],
        )?;
        matched += 1;
        if matched == MAX_LEADS_PER_RULE {
            break;
        }
    }
    Ok(added)
}

struct Attempt {
    line: i64,
    boot: Option<String>,
    host: Option<String>,
    account: String,
    ip: String,
    utc: Option<String>,
    stamp: String,
    method: String,
    accepted: bool,
    file: String,
}
impl Attempt {
    fn key(&self) -> (&Option<String>, &str, &str, &Option<String>) {
        (&self.host, &self.account, &self.ip, &self.boot)
    }
}

pub(super) fn auth(
    path: &Path,
    db: &Connection,
    case: &Connection,
    pack: &CorrelationPack,
    journal: bool,
) -> Result<usize, String> {
    let (table, scope, location) = if journal {
        (
            "linux_journal",
            "coalesce(machine_id,'')||':'||boot_id",
            "entry",
        )
    } else {
        ("linux_auth", "NULL", "line")
    };
    let retry = rule(pack, "linux_ssh_retry");
    let root = rule(pack, "linux_root_ssh");
    if (retry.is_none() && root.is_none()) || !table_exists(db, table) {
        return Ok(0);
    }
    let n = retry.map_or(3, |r| r.minimum_count.clamp(1, 100));
    let recovered = journal
        && table_exists(db, "journal_recovery")
        && db
            .query_row("SELECT EXISTS(SELECT 1 FROM journal_recovery)", [], |r| {
                r.get::<_, bool>(0)
            })
            .map_err(|e| e.to_string())?;
    let minutes = retry.map_or(10, |r| r.window_minutes.clamp(1, 1440));
    let mut sql=db.prepare(&format!("SELECT rowid,host,account,remote_ip,time_utc,original_time,method,kind='ssh_accepted',source_path,{scope} AS boot_scope
        FROM {table} WHERE kind IN ('ssh_failed','ssh_accepted') AND invalid_user=0
        ORDER BY host,account,remote_ip,boot_scope,time_utc,rowid")).map_err(|e|e.to_string())?;
    let rows = sql
        .query_map([], |r| {
            Ok(Attempt {
                line: r.get(0)?,
                host: r.get(1)?,
                account: r.get(2)?,
                ip: r.get(3)?,
                utc: r.get(4)?,
                stamp: r.get(5)?,
                method: r.get(6)?,
                accepted: r.get(7)?,
                file: r.get(8)?,
                boot: r.get(9)?,
            })
        })
        .map_err(|e| e.to_string())?;
    let mut added = 0;
    let (mut roots, mut retries) = (0, 0);
    // A single source file and one account/host/address at a time. Success
    // ends a run, and a failure cannot support multiple accepted logins.
    let mut failures = VecDeque::<(Attempt, DateTime<Utc>)>::new();
    for item in rows {
        let a = item.map_err(|e| e.to_string())?;
        if failures
            .back()
            .is_some_and(|(last, _)| last.key() != a.key())
        {
            failures.clear()
        }
        let time = a.utc.as_deref().and_then(source_time);
        if !a.accepted {
            if let Some(t) = time.filter(|_| a.host.is_some() && retry.is_some()) {
                if failures.len() == n {
                    failures.pop_front();
                }
                failures.push_back((a, t));
            }
            continue;
        }
        let link = source(path, table, a.line);
        let root_hit = root.filter(|_| a.account == "root" && roots < MAX_LEADS_PER_RULE);
        let window = retry.filter(|_| {
            retries < MAX_LEADS_PER_RULE
                && failures.len() == n
                && time.is_some_and(|end| {
                    failures.iter().all(|(f, t)| {
                        f.line < a.line
                            && *t < end
                            && end.signed_duration_since(*t) <= chrono::Duration::minutes(minutes)
                    })
                })
        });
        if (root_hit.is_some() || window.is_some()) && source_event_id(case, &link).is_some() {
            let host = a.host.as_deref().unwrap_or("unknown host");
            let target = format!(
                "{}@{host} from {} · {} · {} · {location} {}",
                a.account,
                a.ip,
                a.utc.as_deref().unwrap_or(&a.stamp),
                a.file,
                a.line
            );
            let mut evidence = json!({"account":a.account,"host":a.host,"remote_ip":a.ip,"method":a.method,
                "accepted_utc":a.utc,"original_time":a.stamp,"file":a.file,(location):a.line});
            if let Some(scope) = a.boot.as_ref() {
                evidence["machine_and_boot"] = json!(scope);
            }
            if recovered {
                evidence["recovered_from_damaged_journal"] = json!(true);
            }
            if let Some(r) = root_hit {
                added += insert_source_lead(
                    case,
                    r,
                    &target,
                    evidence.clone(),
                    std::slice::from_ref(&link),
                    &[],
                )?;
                roots += 1;
            }
            if let Some(r) = window {
                let mut links = failures
                    .iter()
                    .map(|(f, _)| source(path, table, f.line))
                    .collect::<Vec<_>>();
                if links.iter().all(|l| source_event_id(case, l).is_some()) {
                    links.push(link);
                    evidence["window_minutes"] = json!(minutes);
                    evidence["preceding_failures"] = json!(failures
                        .iter()
                        .map(|(f, _)| json!({(location):f.line,"time_utc":f.utc,"method":f.method}))
                        .collect::<Vec<_>>());
                    added += insert_source_lead(case, r, &target, evidence, &links, &[])?;
                    retries += 1;
                }
            }
        }
        failures.clear();
    }
    Ok(added)
}

pub(super) fn configuration_and_processes(
    path: &Path,
    db: &Connection,
    case: &Connection,
    pack: &CorrelationPack,
    parser: &str,
) -> Result<usize, String> {
    let mut added = 0;
    let checks = if parser == "linux-persistence" {
        vec![
            ("linux_preload_temporary","linux_persistence","SELECT rowid,target,source_path,line,NULL,
                json_object('library',target,'source_path',source_path,'line',line)
                FROM linux_persistence WHERE kind='loader_preload' ORDER BY rowid"),
            ("linux_autostart_temporary","linux_persistence","SELECT rowid,target,source_path,line,NULL,
                json_object('program',target,'name',display_name,'only_show_in',only_show_in,
                'not_show_in',not_show_in,'try_exec',try_exec,'source_path',source_path,'line',line)
                FROM linux_persistence WHERE kind='xdg_autostart' AND hidden=0 AND coalesce(gnome_enabled,1)=1
                AND target IS NOT NULL ORDER BY rowid")
        ]
    } else if parser == "linux-container" {
        vec![
            ("linux_docker_privileged","linux_containers","SELECT rowid,container_id,source_path,record,NULL,
                json_object('container_id',container_id,'container',name,'image',image,'privileged',json('true'),
                'network_mode',network_mode,'pid_mode',pid_mode,'source_path',source_path,'record',record)
                FROM linux_containers WHERE container_id IS NOT NULL AND privileged=1 ORDER BY rowid"),
            ("linux_docker_socket","linux_mounts","SELECT min(rowid),container_id||' '||destination,source_path,record,NULL,
                json_object('container_id',container_id,'host_path',host_path,'destination',destination,'source_path',source_path,
                'record',record,'origin',origin) FROM linux_mounts WHERE container_id IS NOT NULL AND host_path IN ('/var/run/docker.sock','/run/docker.sock')
                GROUP BY record,container_id,host_path,destination ORDER BY min(rowid)"),
            ("linux_docker_root","linux_mounts","SELECT min(rowid),container_id||' '||destination,source_path,record,NULL,
                json_object('container_id',container_id,'host_path',host_path,'destination',destination,'source_path',source_path,
                'record',record,'origin',origin,'writable',json('true')) FROM linux_mounts WHERE container_id IS NOT NULL AND host_path='/' AND writable=1
                GROUP BY record,container_id,destination ORDER BY min(rowid)")
        ]
    } else if parser == "linux-processes" {
        vec![("linux_socket_temporary","linux_sockets", "SELECT s.rowid,s.executable,s.source_path,s.line,s.pid,
            json_object('process',s.process,'pid',s.pid,'executable',s.executable,'process_source',s.process_source,
            'executable_source',p.executable_source,'descriptor_source',s.descriptor_source,'descriptor',s.descriptor,
            'inode',s.inode,'network_file',s.source_path,'line',s.line,'protocol',s.protocol,'state',s.state,
            'local_address',s.src_address,'local_port',s.src_port,'peer_address',s.dst_address,'peer_port',s.dst_port)
            FROM linux_sockets s JOIN linux_processes p ON s.pid=p.pid WHERE s.executable IS NOT NULL ORDER BY s.rowid")]
    } else {
        vec![
            ("linux_root_key","linux_access","SELECT rowid,fingerprint,source_path,line,NULL,
                json_object('account',account,'fingerprint',fingerprint,'type',key_type,'options',key_options,'source_path',source_path,'line',line)
                FROM linux_access WHERE kind='authorized_key' AND account='root' ORDER BY rowid"),
            ("linux_sudo_all","linux_access","SELECT rowid,account,source_path,line,NULL,
                json_object('account',account,'host_scope',host_scope,'run_as',run_as,'password_tag',password_tag,'commands',program,'source_path',source_path,'line',line)
                FROM linux_access WHERE kind='sudo_grant' AND program='ALL' AND password_tag='NOPASSWD'
                AND (run_as IN ('root','ALL') OR run_as GLOB 'root:*' OR run_as GLOB 'ALL:*') ORDER BY rowid"),
            ("linux_startup_temporary","linux_access","SELECT rowid,program,source_path,line,NULL,
                json_object('account',account,'entry',kind,'path',program,'source_path',source_path,'line',line)
                FROM linux_access WHERE kind IN ('startup_source','startup_program') ORDER BY rowid")
        ]
    };
    for (kind, table, sql) in checks {
        let Some(r) = rule(pack, kind) else { continue };
        if !table_exists(db, table) {
            continue;
        }
        let mut stmt = db.prepare(sql).map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                    row.get::<_, String>(5)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        let mut matched = 0;
        for row in rows {
            let (id, label, file, line, process, details) = row.map_err(|e| e.to_string())?;
            if kind.ends_with("_temporary")
                && (!r
                    .path_markers
                    .iter()
                    .any(|prefix| !prefix.is_empty() && label.starts_with(prefix))
                    || label.split('/').any(|v| v == ".."))
            {
                continue;
            }
            let mut refs = vec![source(path, table, id)];
            let mut detail: Value = serde_json::from_str(&details).map_err(|e| e.to_string())?;
            if parser == "linux-container" {
                if let Some(check) = crate::container_evidence::check(
                    case,
                    &refs[0].database,
                    detail["container_id"].as_str(),
                )
                .map_err(|e| e.to_string())?
                {
                    detail["identity_confidence"] = json!(check.status);
                    detail["identity_checks"] = json!(check.reason);
                }
            }
            if kind == "linux_docker_privileged" {
                link_memberships(case, &mut refs, &mut detail)?;
            }
            let file = crate::paths::readable(&file);
            let unit = if parser == "linux-container" {
                "record"
            } else {
                "line"
            };
            let mut target = format!("{label} · {file} · {unit} {line}");
            if let Some(pid) = process {
                refs.push(source(path, "linux_processes", pid));
                target.push_str(&format!(
                    " · PID {pid} · FD {}",
                    detail["descriptor"].as_str().unwrap_or_default()
                ));
            }
            if refs.iter().any(|v| source_event_id(case, v).is_none()) {
                continue;
            }
            added += insert_source_lead(case, r, &target, detail, &refs, &[])?;
            matched += 1;
            if matched >= MAX_LEADS_PER_RULE {
                break;
            }
        }
    }
    Ok(added)
}

pub(super) fn login_series(case: &Connection, pack: &CorrelationPack) -> Result<usize, String> {
    let Some(r) = rule(pack, "linux_accounting_retry") else {
        return Ok(0);
    };
    if !table_exists(case, "linux_login_index") {
        return Ok(0);
    }
    let n = r.minimum_count.clamp(1, 100);
    let minutes = r.window_minutes.clamp(1, 1440);
    let window = minutes * 60_000_000;
    // One time-ordered account and IP at a time. Copies and overlapping rotations
    // cannot increase the number of distinct failure times.
    let mut stmt=case.prepare("SELECT folder,account,ip,stamp,accepted,pid,terminal,file,source_database,source_offset
        FROM linux_login_index ORDER BY folder,account,ip,stamp,accepted").map_err(|e|e.to_string())?;
    struct Point {
        key: (String, String, String),
        stamp: i64,
        ok: bool,
        link: SourceRef,
        detail: Value,
    }
    let mut failures = VecDeque::<Point>::new();
    let mut added = 0;
    let rows=stmt.query_map([],|row|{
        let stamp:i64=row.get(3)?;
        let offset:i64=row.get(9)?;
        Ok(Point{key:(row.get(0)?,row.get(1)?,row.get(2)?),stamp,ok:row.get(4)?,
            link:SourceRef{database:row.get(8)?,table:"linux_sessions".into(),rowid:offset},
            detail:json!({"time_utc":DateTime::from_timestamp_micros(stamp).map(|t|t.to_rfc3339()),
                "pid":row.get::<_,Option<i64>>(5)?,"terminal":row.get::<_,Option<String>>(6)?,
                "file":row.get::<_,String>(7)?,"offset":offset})})
    }).map_err(|e|e.to_string())?;
    let mut matched = 0;
    for row in rows {
        let p = row.map_err(|e| e.to_string())?;
        if failures.back().is_some_and(|last| last.key != p.key) {
            failures.clear()
        }
        if !p.ok {
            if failures.back().is_some_and(|last| last.stamp == p.stamp) {
                continue;
            }
            if failures.len() == n {
                failures.pop_front();
            }
            failures.push_back(p);
            continue;
        }
        if failures.len() == n
            && failures
                .iter()
                .all(|f| f.stamp < p.stamp && p.stamp.saturating_sub(f.stamp) <= window)
            && p.key
                .2
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast())
        {
            let mut refs = failures.iter().map(|f| f.link.clone()).collect::<Vec<_>>();
            refs.push(p.link.clone());
            if refs.iter().all(|v| source_event_id(case, v).is_some()) {
                let target = format!(
                    "{} from {} · {} · {}",
                    p.key.1,
                    p.key.2,
                    DateTime::from_timestamp_micros(p.stamp)
                        .map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string())
                        .unwrap_or_default(),
                    format_args!(
                        "{} (byte {})",
                        crate::paths::readable(&p.key.0),
                        p.link.rowid
                    )
                );
                let evidence = json!({"account":p.key.1,"remote_ip":p.key.2,"window_minutes":minutes,"session":p.detail,
                    "preceding_failures":failures.iter().map(|f|&f.detail).collect::<Vec<_>>()});
                added += insert_source_lead(case, r, &target, evidence, &refs, &[])?;
                matched += 1;
                if matched >= MAX_LEADS_PER_RULE {
                    break;
                }
            }
        }
        failures.clear();
    }
    Ok(added)
}

// Keep the configuration lead even if process data is absent. Cross-reference
// a bounded sample of complete Docker memberships, never inferred privileges.
fn link_memberships(
    case: &Connection,
    refs: &mut Vec<SourceRef>,
    detail: &mut Value,
) -> Result<(), String> {
    if !table_exists(case, "linux_container_index") {
        return Ok(());
    }
    let mut stmt = case
        .prepare(
            "SELECT m.source_database,m.source_row,m.file,m.record,m.process,m.pid
        FROM linux_container_index cfg JOIN linux_container_index m
        ON m.scope=cfg.scope AND m.container_id=cfg.container_id AND m.kind='membership'
        WHERE cfg.source_database=?1 AND cfg.source_row=?2 AND cfg.privileged=1
        AND NOT EXISTS (SELECT 1 FROM linux_container_index x WHERE x.scope=cfg.scope
            AND x.container_id=cfg.container_id AND x.privileged=0)
        ORDER BY m.pid,m.source_database LIMIT 25",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![refs[0].database, refs[0].rowid], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, i64>(5)?,
            ))
        })
        .map_err(|e| e.to_string())?;
    let mut members = Vec::new();
    for row in rows {
        let (db, id, file, line, process, pid) = row.map_err(|e| e.to_string())?;
        let links = [
            source(Path::new(&db), "linux_cgroups", id),
            source(Path::new(&db), "linux_processes", pid),
        ];
        if source_event_ids(case, &links).len() == 2 {
            refs.extend(links);
            members.push(json!({"process":process,"pid":pid,"cgroup_file":file,"line":line}));
        }
    }
    if !members.is_empty() {
        detail["sample_processes"] = json!(members)
    }
    Ok(())
}

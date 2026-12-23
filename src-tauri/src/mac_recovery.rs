//! Put cross-checks alongside source rows. Never modify parser databases,
//! assign an inferred actor, or sort an estimate as a recorded timestamp.
use crate::paths::display;
use rusqlite::{params, Connection, OpenFlags, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub fn clock_root(input: &Path, evidence: &Path) -> PathBuf {
    let mut folder = if input.ends_with("var/db") {
        let base = input.ancestors().nth(2).unwrap_or(input);
        if base.ends_with("private") {
            base.parent().unwrap_or(base)
        } else {
            base
        }
    } else if input.is_dir() && input.extension().is_none() {
        input
    } else {
        input.parent().unwrap_or(input)
    };
    if folder.ends_with("System/Volumes/Data") {
        folder = folder.ancestors().nth(3).unwrap_or(folder)
    }
    if folder.starts_with(evidence) {
        folder.to_owned()
    } else {
        evidence.to_owned()
    }
}

pub fn clock_inputs(output: &Path) -> Result<Vec<Value>> {
    let db = Connection::open_with_flags(output, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let mut stmt =
        db.prepare("SELECT boot_uuid,path,sha256,local FROM macos_clock_files ORDER BY 1,2")?;
    let rows = stmt.query_map([], |r| {
        Ok(
            json!({"boot":r.get::<_,String>(0)?,"path":r.get::<_,String>(1)?,
        "sha256":r.get::<_,String>(2)?,"in_log_store":r.get::<_,bool>(3)?}),
        )
    })?;
    rows.collect()
}

fn schema(db: &Connection) -> Result<()> {
    db.execute_batch("
    CREATE TABLE IF NOT EXISTS mac_web_network(event_id INTEGER PRIMARY KEY,scope TEXT,domain TEXT,stamp TEXT,category TEXT);
    CREATE INDEX IF NOT EXISTS mac_web_endpoint ON mac_web_network(scope,domain,stamp);
    CREATE TABLE IF NOT EXISTS mac_log_review(
      event_id INTEGER PRIMARY KEY,collection TEXT NOT NULL,boot TEXT,ticks TEXT,thread TEXT,pid TEXT,
      exported INTEGER,estimate TEXT,basis TEXT,donor TEXT,clock TEXT);
    CREATE INDEX IF NOT EXISTS mac_child_boot ON mac_log_review(boot,pid,collection) WHERE exported=0 AND boot IS NOT NULL;
    CREATE INDEX IF NOT EXISTS mac_export_boot ON mac_log_review(boot) WHERE exported=1;
    CREATE INDEX IF NOT EXISTS mac_tick ON mac_log_review(collection,boot,ticks,thread,exported);
    CREATE TABLE IF NOT EXISTS mac_observations(
      event_id INTEGER,path TEXT,scope TEXT,kind TEXT,file_id TEXT,pid INTEGER,uid INTEGER,session INTEGER,
      outcome INTEGER,mask INTEGER,PRIMARY KEY(event_id,path)) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS mac_path ON mac_observations(scope,path,kind);
    CREATE INDEX IF NOT EXISTS mac_session ON mac_observations(scope,session,uid,kind);
    CREATE TABLE IF NOT EXISTS mac_file_context(
      event_id INTEGER PRIMARY KEY, confidence TEXT,reason TEXT,audit_id INTEGER,log_id INTEGER,
      session_id INTEGER,metadata_utc TEXT);
    CREATE TABLE IF NOT EXISTS mac_log_check(
      event_id INTEGER PRIMARY KEY,confidence TEXT,time_utc TEXT,reference_id INTEGER,note TEXT);
    ")
}

pub(crate) fn path_key(path: &str) -> Option<String> {
    let p = path.trim_start_matches('/');
    let p = p.strip_prefix("System/Volumes/Data/").unwrap_or(p);
    if p.is_empty()
        || p.contains(['\\', ':', '\0'])
        || p.split('/').any(|v| matches!(v, "" | "." | ".."))
    {
        return None;
    }
    Some(
        if p.starts_with("etc/") || p.starts_with("var/") || p.starts_with("tmp/") {
            format!("private/{p}")
        } else {
            p.into()
        },
    )
}

// Accept only an explicit operation with a complete pathname. Text merely
// mentioning a file or reporting an attempted operation is not an audit event.
fn log_path(text: &str) -> Option<(String, i64)> {
    let (op, path) = text.split_once(' ')?;
    let mask = match op.to_ascii_lowercase().as_str() {
        "modified" | "wrote" | "truncated" => 0x10,
        "created" => 1,
        "deleted" | "unlinked" | "removed" => 2,
        "renamed" => 8,
        _ => return None,
    };
    let path = path
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(path);
    if !path.starts_with('/') {
        return None;
    }
    Some((path_key(path)?, mask))
}

pub fn index(db: &Connection, source: &str, parser: &str) -> Result<()> {
    schema(db)?;
    if parser == "macos-unified" {
        let mut logs=db.prepare("SELECT e.id,a.scope,a.source_path,a.boot_uuid,a.continuous_time,a.thread_id,a.pid,
            a.estimated_utc,a.time_basis,a.message_source,a.clock_sources,a.message,a.uid,a.process,a.subsystem,a.time_utc
            FROM events e JOIN source.macos_activity a ON a.rowid=e.source_sql_rowid WHERE e.source_database=?1")?;
        let mut rows = logs.query([source])?;
        let mut add = db.prepare_cached(
            "INSERT OR REPLACE INTO mac_log_review VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        )?;
        let mut obs = db.prepare_cached(
            "INSERT OR REPLACE INTO mac_observations VALUES(?,?,?,'log',NULL,?,?,NULL,NULL,?)",
        )?;
        let mut network =
            db.prepare_cached("INSERT OR REPLACE INTO mac_web_network VALUES(?,?,?,?,?)")?;
        while let Some(r) = rows.next()? {
            let event: i64 = r.get(0)?;
            let scope: String = r.get(1)?;
            let file: String = r.get(2)?;
            let export = !file.ends_with(".tracev3");
            let standalone = scope == file || scope.ends_with(".logarchive");
            let collection = if standalone {
                Path::new(&scope).parent().map(display).unwrap_or_default()
            } else {
                scope.clone()
            };
            let boot = r
                .get::<_, Option<String>>(3)?
                .map(|s| s.replace('-', "").to_ascii_uppercase())
                .filter(|s| {
                    s.len() == 32
                        && s.bytes().all(|b| b.is_ascii_hexdigit())
                        && s.bytes().any(|b| b != b'0')
                });
            // Index exact tick matches and recovery details only.
            if boot.is_some() || !export || r.get_ref(8)?.as_str().is_ok() {
                add.execute(params![
                    event,
                    collection,
                    boot,
                    r.get::<_, rusqlite::types::Value>(4)?,
                    r.get::<_, rusqlite::types::Value>(5)?,
                    r.get::<_, rusqlite::types::Value>(6)?,
                    export,
                    r.get::<_, rusqlite::types::Value>(7)?,
                    r.get::<_, rusqlite::types::Value>(8)?,
                    r.get::<_, rusqlite::types::Value>(9)?,
                    r.get::<_, rusqlite::types::Value>(10)?
                ])?;
            }
            if !standalone && r.get_ref(11)?.as_str().is_ok_and(|s| s.len() < 65536) {
                if !export {
                    if let Some((domain, category)) = crate::normalize::browser::network_host(
                        r.get_ref(13)?.as_str().unwrap_or_default(),
                        r.get_ref(14)?.as_str().unwrap_or_default(),
                        r.get_ref(11)?.as_str().unwrap_or_default(),
                    ) {
                        network.execute(params![
                            event,
                            scope,
                            domain,
                            r.get::<_, Option<String>>(15)?,
                            category
                        ])?;
                    }
                }
                if let Some((path, mask)) = r.get_ref(11)?.as_str().ok().and_then(log_path) {
                    obs.execute(params![
                        event,
                        path,
                        scope,
                        r.get::<_, rusqlite::types::Value>(6)?,
                        r.get::<_, rusqlite::types::Value>(12)?,
                        mask
                    ])?;
                }
            }
        }
        crosscheck(db, source)?;
    } else if parser == "macos-logins" {
        let mut s=db.prepare("SELECT e.id,a.scope,a.kind,a.file_id,a.pid,a.uid,a.session_id,a.status,a.file_path,a.other_file_path,a.event_code
          FROM source.macos_records a JOIN events e ON e.source_sql_rowid=a.rowid AND e.source_database=?1
          WHERE a.kind LIKE 'macos_file_%' OR a.session_id IS NOT NULL")?;
        let mut rows = s.query([source])?;
        let mut insert = db.prepare_cached(
            "INSERT OR REPLACE INTO mac_observations VALUES(?,?,?,?,?,?,?,?,?,?)",
        )?;
        while let Some(r) = rows.next()? {
            let kind: String = r.get(2)?;
            let mask = match kind.as_str() {
                "macos_file_create" => 17,
                "macos_file_truncate" => 16,
                "macos_file_unlink" | "macos_file_rmdir" => 2,
                "macos_file_chmod" | "macos_file_chown" => 256,
                "macos_file_rename" => 8,
                "macos_file_mkdir" => 129,
                "macos_login" | "macos_window_login" | "macos_ssh_login" => -1,
                "macos_logout" | "macos_window_logout" => -2,
                _ => continue,
            };
            for index in [8, 9] {
                let path = if mask < 0 && index == 8 {
                    String::new()
                } else {
                    let Some(p) = r
                        .get_ref(index)?
                        .as_str()
                        .ok()
                        .filter(|v| v.starts_with('/'))
                        .and_then(path_key)
                    else {
                        continue;
                    };
                    p
                };
                insert.execute(params![
                    r.get::<_, rusqlite::types::Value>(0)?,
                    path,
                    r.get::<_, rusqlite::types::Value>(1)?,
                    kind,
                    r.get::<_, rusqlite::types::Value>(3)?,
                    r.get::<_, rusqlite::types::Value>(4)?,
                    r.get::<_, rusqlite::types::Value>(5)?,
                    r.get::<_, rusqlite::types::Value>(6)?,
                    r.get::<_, rusqlite::types::Value>(7)?,
                    mask
                ])?;
            }
        }
    } else {
        let mut s=db.prepare("SELECT e.id,a.scope,a.path,a.file_id,a.flags
          FROM source.macos_activity a JOIN events e ON e.source_sql_rowid=a.rowid AND e.source_database=?1
          WHERE a.path_hex IS NULL AND a.path<>''")?;
        let mut rows = s.query([source])?;
        let mut insert=db.prepare_cached("INSERT OR REPLACE INTO mac_observations VALUES(?,?,?,'journal',?,NULL,NULL,NULL,NULL,?)")?;
        while let Some(r) = rows.next()? {
            let Some(path) = path_key(r.get_ref(2)?.as_str().unwrap_or_default()) else {
                continue;
            };
            let flags = r.get::<_, String>(4)?;
            let mask = i64::from_str_radix(flags.trim_start_matches("0x"), 16).unwrap_or(0);
            insert.execute(params![
                r.get::<_, rusqlite::types::Value>(0)?,
                path,
                r.get::<_, rusqlite::types::Value>(1)?,
                r.get::<_, rusqlite::types::Value>(3)?,
                mask
            ])?;
        }
    }
    link_changes(db, source)
}

fn crosscheck(db: &Connection, source: &str) -> Result<()> {
    // Avoid building the comparison set for millions of native events when no export exists.
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM mac_log_review WHERE exported=1 AND boot IS NOT NULL)",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(());
    }
    // Match only complete identities. A clock estimate never votes as an independent source.
    db.execute(
        "CREATE TEMP TABLE mac_ticks AS SELECT DISTINCT collection,boot,ticks,thread
        FROM mac_log_review n JOIN events e ON e.id=n.event_id WHERE e.source_database=?1
        AND n.boot IS NOT NULL AND n.thread IS NOT NULL AND n.ticks IS NOT NULL",
        [source],
    )?;
    db.execute_batch("CREATE UNIQUE INDEX match_tick ON mac_ticks(collection,boot,ticks,thread);
     DELETE FROM mac_log_check WHERE event_id IN (SELECT n.event_id FROM mac_ticks t
        JOIN mac_log_review n USING(collection,boot,ticks,thread) WHERE n.exported=0);
    INSERT OR REPLACE INTO mac_log_check
    WITH pairs AS (
      SELECT n.event_id AS id, min(x.event_id) AS ref, en.timestamp_utc AS stamp,
       min(ex.timestamp_utc) AS other,max(ex.timestamp_utc) AS latest
      FROM mac_ticks t JOIN mac_log_review n USING(collection,boot,ticks,thread) JOIN mac_log_review x ON
       x.collection=n.collection AND x.boot=n.boot AND x.ticks=n.ticks AND x.thread=n.thread
       AND x.exported=1 AND (x.pid=n.pid OR n.pid IS NULL OR x.pid IS NULL)
      JOIN events en ON en.id=n.event_id JOIN events ex ON ex.id=x.event_id
      WHERE n.exported=0 AND n.thread<>'0' AND n.ticks<>'' AND ex.timestamp_utc IS NOT NULL
       AND NOT EXISTS(SELECT 1 FROM mac_log_review dup WHERE dup.collection=n.collection AND dup.boot=n.boot
         AND dup.ticks=n.ticks AND dup.thread=n.thread AND dup.exported=0 AND dup.event_id<>n.event_id)
      GROUP BY n.event_id
    ), verdict AS (SELECT *, other<>latest OR (stamp IS NOT NULL AND stamp<>other) AS conflict FROM pairs)
    SELECT id,CASE WHEN conflict THEN 'Unknown' ELSE 'Corroborated' END,
       CASE WHEN NOT conflict THEN other END,ref,
       CASE WHEN conflict THEN 'Conflicting dates for this boot, thread and tick. Review both sources.'
       WHEN stamp IS NULL THEN 'Dated export matched the boot, thread and clock ticks. The native timestamp is missing.'
       ELSE 'Dated export agrees with the native clock.' END FROM verdict;
    DROP TABLE mac_ticks;")?;
    Ok(())
}

// An import audit records the original extracted file's mtime before Windows creates
// the case copy. No journal-supplied path is ever used to open a file.
fn import_dates(db: &Connection) -> std::collections::HashMap<String, String> {
    let mut dates = std::collections::HashMap::new();
    let Some(case) = db.path().map(Path::new).and_then(|p| p.parent()?.parent()) else {
        return dates;
    };
    let Ok(files) = std::fs::read_dir(case.join("AUDIT")) else {
        return dates;
    };
    for file in files.flatten().filter(|f| {
        f.file_name()
            .to_string_lossy()
            .starts_with("evidence-import-")
    }) {
        if !file.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }
        let Some(obj) = std::fs::File::open(file.path())
            .ok()
            .and_then(|f| serde_json::from_reader::<_, Value>(std::io::BufReader::new(f)).ok())
        else {
            continue;
        };
        let (Some(root), Some(items)) = (obj["destination"].as_str(), obj["items"].as_array())
        else {
            continue;
        };
        for i in items {
            if let (Some(p), Some(t)) = (i["path"].as_str(), i["source_modified_utc"].as_str()) {
                dates.insert(
                    display(&Path::new(root).join(p)).replace('\\', "/"),
                    t.to_owned(),
                );
            }
        }
    }
    dates
}

fn link_changes(db: &Connection, source: &str) -> Result<()> {
    // Process new observations in either order and invalidate previously unique matches.
    db.execute(
        "CREATE TEMP TABLE affected_mac AS SELECT DISTINCT o.scope,o.path FROM mac_observations o
       JOIN events e ON e.id=o.event_id WHERE e.source_database=?1",
        [source],
    )?;
    db.execute_batch(
        "CREATE UNIQUE INDEX affected_path ON affected_mac(scope,path);
        INSERT OR IGNORE INTO affected_mac SELECT a.scope,a.path FROM mac_observations a
        JOIN affected_mac m ON a.scope=m.scope AND m.path='' WHERE a.kind LIKE 'macos_file_%';",
    )?;
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM affected_mac WHERE path<>'')",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return db.execute_batch("DROP TABLE affected_mac;");
    }
    let dates = if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM events WHERE source_database=?1 AND parser='macos-fsevents')",
        [source],
        |r| r.get::<_, bool>(0),
    )? {
        Default::default()
    } else {
        import_dates(db)
    };
    if !dates.is_empty() {
        let mut q=db.prepare("SELECT j.event_id,j.scope,j.path FROM affected_mac m JOIN mac_observations j USING(scope,path) WHERE j.kind='journal'")?;
        let mut insert=db.prepare_cached("INSERT OR REPLACE INTO mac_file_context(event_id,confidence,reason,metadata_utc) VALUES(?,'Unknown','Captured file modification time only. Actor and event time unknown.',?)")?;
        let mut rows = q.query([])?;
        while let Some(r) = rows.next()? {
            let scope = r.get::<_, String>(1)?.replace('\\', "/");
            let path = r.get::<_, String>(2)?;
            if let Some(t) = dates
                .get(&format!("{scope}/{path}"))
                .or_else(|| dates.get(&format!("{scope}/System/Volumes/Data/{path}")))
            {
                insert.execute(params![r.get::<_, i64>(0)?, t])?;
            }
        }
    }
    db.execute_batch("
    UPDATE mac_file_context SET log_id=NULL,reason='Captured file modification time only. Actor and event time unknown.'
        WHERE metadata_utc IS NOT NULL AND audit_id IS NULL AND log_id IS NOT NULL AND event_id IN
        (SELECT j.event_id FROM affected_mac m JOIN mac_observations j USING(scope,path) WHERE j.kind='journal');
    DELETE FROM mac_file_context WHERE metadata_utc IS NULL AND audit_id IS NULL AND log_id IS NOT NULL AND event_id IN
        (SELECT j.event_id FROM affected_mac m JOIN mac_observations j USING(scope,path) WHERE j.kind='journal');
    CREATE TEMP TABLE checks AS
    WITH candidates AS (
      SELECT j.event_id AS id,a.event_id AS audit,j.scope,j.path,j.mask,a.pid,a.uid,a.session,
             a.file_id IS NOT NULL AND a.file_id=j.file_id AND a.file_id NOT IN ('0','18446744073709551615') AS same_id,
             ea.timestamp_utc AS stamp
      FROM affected_mac m JOIN mac_observations j USING(scope,path)
      JOIN mac_observations a USING(scope,path) JOIN events ea ON ea.id=a.event_id
      WHERE j.kind='journal' AND a.kind LIKE 'macos_file_%' AND a.outcome=0 AND (j.mask & a.mask)<>0
       AND ea.timestamp_utc IS NOT NULL AND (a.file_id IS NULL OR j.file_id IS NULL OR a.file_id=j.file_id)
    ), counted AS (
      SELECT *,count(*) OVER(PARTITION BY id) AS n,count(*) OVER(PARTITION BY audit,path) AS uses FROM candidates
    )
    SELECT id, min(audit) AS audit,min(scope) AS scope,min(path) AS path,min(mask) AS mask,
      min(pid) AS pid,min(uid) AS uid,min(session) AS session,min(stamp) AS stamp,min(same_id) AS same_id,
      max(n)>1 OR max(uses)>1 AS ambiguous FROM counted GROUP BY id;
    INSERT OR REPLACE INTO mac_file_context
    SELECT c.id,CASE WHEN c.ambiguous THEN 'Unknown' WHEN c.same_id THEN 'Corroborated' ELSE 'Unknown' END,
     CASE WHEN c.ambiguous THEN 'Several operations or changes fit. No actor assigned.'
     WHEN c.same_id THEN 'One successful audit operation matches the collection, path, change and file ID.'
     ELSE 'One audit operation has the same path and change. No matching file ID. Review the candidate.' END,
     CASE WHEN NOT c.ambiguous THEN c.audit END,NULL,NULL,old.metadata_utc
     FROM checks c LEFT JOIN mac_file_context old ON old.event_id=c.id;
    CREATE TEMP TABLE mac_logs AS SELECT c.id,min(l.event_id) AS log_id
      FROM checks c JOIN mac_observations l USING(scope,path) JOIN events e ON e.id=l.event_id
      JOIN mac_observations a ON a.event_id=c.audit AND a.path=c.path
      WHERE NOT c.ambiguous AND l.kind='log' AND (l.mask & c.mask & a.mask)<>0 AND e.timestamp_utc IS NOT NULL
        AND abs((julianday(replace(e.timestamp_utc,' UTC',''))-julianday(replace(c.stamp,' UTC','')))*86400.0)<=2.0
        AND (l.pid IS NULL OR c.pid IS NULL OR l.pid=c.pid)
        AND (c.same_id OR (c.pid>0 AND l.pid=c.pid))
      GROUP BY c.id HAVING count(*)=1;
    UPDATE mac_file_context AS f SET log_id=l.log_id,confidence='Corroborated',
        reason=CASE WHEN c.same_id THEN f.reason||' A Unified Log entry reports the same change within two seconds.'
        ELSE 'A successful audit operation and a Unified Log entry agree on path and change within two seconds. File ID unavailable.' END
        FROM mac_logs l JOIN checks c ON c.id=l.id WHERE f.event_id=l.id;
    UPDATE mac_file_context AS f SET session_id=s.login FROM (
        SELECT c.id,min(l.event_id) AS login FROM checks c
        JOIN mac_observations l ON l.scope=c.scope AND l.uid=c.uid AND l.session=c.session
        JOIN events e ON e.id=l.event_id
        WHERE NOT c.ambiguous AND c.session>0 AND c.session<4294967295 AND l.mask=-1 AND l.outcome=0
        AND e.timestamp_utc<=c.stamp AND NOT EXISTS(SELECT 1 FROM mac_observations x JOIN events y ON y.id=x.event_id
          WHERE x.scope=c.scope AND x.uid=c.uid AND x.session=c.session AND x.mask=-2 AND x.outcome=0
          AND y.timestamp_utc BETWEEN e.timestamp_utc AND c.stamp)
        GROUP BY c.id HAVING count(*)=1) s WHERE f.event_id=s.id AND f.confidence='Corroborated';
    INSERT OR IGNORE INTO mac_file_context(event_id,confidence,reason,log_id)
      SELECT j.event_id,'Unknown','One Unified Log message describes this path and change. The journal has no independent time or actor.',min(l.event_id)
      FROM affected_mac m JOIN mac_observations j USING(scope,path) JOIN mac_observations l USING(scope,path)
      WHERE j.kind='journal' AND l.kind='log' AND (l.mask & j.mask)<>0
      GROUP BY j.event_id HAVING count(*)=1
      ON CONFLICT(event_id) DO UPDATE SET log_id=excluded.log_id,reason=excluded.reason
        WHERE mac_file_context.metadata_utc IS NOT NULL AND mac_file_context.audit_id IS NULL
        AND NOT EXISTS(SELECT 1 FROM checks WHERE id=excluded.event_id);
    DROP TABLE checks; DROP TABLE mac_logs; DROP TABLE affected_mac;")
}

#[derive(serde::Serialize, Default)]
pub struct Review {
    pub confidence: String,
    pub reason: String,
    pub links: Vec<Link>,
    pub details: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub activity: Vec<crate::mac_files::trash::Action>,
}
#[derive(serde::Serialize)]
pub struct Link {
    pub event_id: i64,
    pub role: String,
    pub summary: String,
}
pub(crate) fn link(
    db: &Connection,
    review: &mut Review,
    id: Option<i64>,
    role: &str,
) -> Result<()> {
    if let Some(event_id) = id {
        let line = db.query_row(
            "SELECT coalesce(timestamp_utc,'Time unknown'),substr(summary,1,320),user,process
        FROM events WHERE id=?",
            [event_id],
            |r| {
                let mut s = format!("{} · {}", r.get::<_, String>(0)?, r.get::<_, String>(1)?);
                for i in [2, 3] {
                    if let Some(t) = r.get::<_, Option<String>>(i)? {
                        s.push_str(&format!(" · {t}"))
                    }
                }
                Ok(s)
            },
        )?;
        review.links.push(Link {
            event_id,
            role: role.into(),
            summary: line,
        });
    }
    Ok(())
}

pub fn review(db: &Connection, event: i64, kind: &str) -> Result<Option<Review>> {
    if kind.starts_with("macos_files_") {
        return crate::mac_files::review(db,event);
    }
    if kind.starts_with("macos_net_") {
        return crate::mac_network::review(db,event);
    }
    if kind.starts_with("macos_access_") {
        return crate::mac_access::review(db,event);
    }
    if kind.starts_with("macos_app_") {
        return crate::mac_apps::review(db,event);
    }
    if kind.starts_with("macos_web_") {
        return crate::mac_web::review(db, event, kind);
    }
    if kind.starts_with("macos_launch_")
        || kind.starts_with("macos_background_")
        || matches!(
            kind,
            "macos_login_item" | "macos_login_hook" | "macos_logout_hook"
        )
    {
        return crate::mac_startup::review(db, event, kind);
    }
    use rusqlite::OptionalExtension;
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='mac_log_review')",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(None);
    }
    let mut out = Review::default();
    if kind == "macos_fsevent" {
        let mut s=db.prepare_cached("SELECT confidence,reason,audit_id,log_id,session_id,metadata_utc FROM mac_file_context WHERE event_id=?")?;
        let mut rows = s.query([event])?;
        if let Some(r) = rows.next()? {
            out.confidence = r.get(0)?;
            out.reason = r.get(1)?;
            let audit = r.get::<_, Option<i64>>(2)?;
            let label = if out.confidence == "Corroborated" {
                "Audit operation"
            } else {
                "Candidate audit operation"
            };
            link(db, &mut out, audit, label)?;
            link(db, &mut out, r.get(3)?, "Unified Log")?;
            link(db, &mut out, r.get(4)?, "Session start")?;
            if let Some(t) = r.get::<_, Option<String>>(5)? {
                out.details.push(format!(
                    "Collected file modified {t}. Extraction can change this value."
                ));
                if let Some(a) = audit {
                    if db.query_row("SELECT abs((julianday(replace(timestamp_utc,' UTC',''))-julianday(replace(?1,' UTC','')))*86400.0)<=2 FROM events WHERE id=?2",params![t,a],|row|row.get::<_,Option<bool>>(0))?.unwrap_or(false) {
                        out.details.push("Modification time agrees with the audit time within two seconds.".into());
                    }
                }
            }
        } else {
            out.confidence = "Unknown".into();
            out.reason="The journal gives the order of changes. No unique supporting operation establishes a time or actor.".into();
        }
    } else if kind.starts_with("macos_unified_") {
        let mut s=db.prepare_cached("SELECT c.confidence,c.note,c.time_utc,c.reference_id,l.estimate,l.basis,l.donor,e.timestamp_utc
          FROM mac_log_review l JOIN events e ON e.id=l.event_id LEFT JOIN mac_log_check c ON c.event_id=l.event_id WHERE l.event_id=?")?;
        let mut rows = s.query([event])?;
        let Some(r) = rows.next()? else {
            return Ok(None);
        };
        let estimate = r.get::<_, Option<String>>(4)?;
        let dated = r.get::<_, Option<String>>(7)?.is_some();
        let basis = r.get::<_, Option<String>>(5)?.unwrap_or_default();
        out.confidence = r.get::<_, Option<String>>(0)?.unwrap_or_else(|| {
            if dated {
                "Confirmed"
            } else if estimate.is_some() {
                "Estimated"
            } else {
                "Unknown"
            }
            .into()
        });
        out.reason = r.get::<_, Option<String>>(1)?.unwrap_or(basis);
        if let Some(t) = r.get::<_, Option<String>>(2)? {
            out.details.push(format!("Export time · {t}"));
        }
        link(db, &mut out, r.get(3)?, "Matching export")?;
        if let Some(t) = estimate {
            out.details.push(format!(
                "Header estimate · {t}. Excluded from timeline ordering."
            ))
        }
        if let Some(path) = r.get::<_, Option<String>>(6)? {
            out.details.push(format!("Message recovered from {path}"))
        }
    } else if kind.starts_with("macos_file_") {
        let success = db
            .query_row(
                "SELECT outcome FROM mac_observations WHERE event_id=? LIMIT 1",
                [event],
                |r| r.get::<_, Option<i64>>(0),
            )
            .optional()?
            .flatten();
        out.confidence = match success {
            Some(0) => "Confirmed",
            Some(_) => "Failed",
            None => "Unknown",
        }
        .into();
        out.reason = match success {
            Some(0) => "The audit trail records a successful operation.",
            Some(_) => "The audit trail records a failed attempt.",
            None => "Review the recorded operation and its return status.",
        }
        .into();
        if success == Some(0) && matches!(kind, "macos_file_rename" | "macos_file_unlink" | "macos_file_rmdir") {
            crate::mac_files::trash::audit(db,event,kind,&mut out)?;
        }
    } else {
        return Ok(None);
    }
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn setup() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE events(id INTEGER PRIMARY KEY,timestamp_utc TEXT,source_database TEXT,parser TEXT,summary TEXT,user TEXT,process TEXT);
          INSERT INTO events VALUES
          (1,NULL,'j','macos-fsevents','keys',NULL,NULL),
          (2,'2026-01-01 11:00:01.000000 UTC','a','macos-logins','audit',NULL,NULL),
          (3,'2026-01-01 10:59:58.000000 UTC','b','macos-logins','login',NULL,NULL),
          (4,'2026-01-01 11:00:00.000000 UTC','c','macos-logins','logout',NULL,NULL),
          (5,'2026-01-01 11:00:00.100000 UTC','l','macos-unified','log',NULL,NULL),
          (6,'2026-01-01 11:00:02.000000 UTC','d','macos-logins','second audit',NULL,NULL),
          (7,NULL,'jj','macos-fsevents','other change',NULL,NULL);").unwrap();
        schema(&db).unwrap();
        db.execute_batch("INSERT INTO mac_observations VALUES(1,'key','A','journal','123',NULL,NULL,NULL,NULL,16),
          (2,'key','A','macos_file_truncate','123',99,501,10,0,16),
          (3,'','A','macos_login',NULL,12,501,10,0,-1);").unwrap();
        db
    }
    fn check(db: &Connection, src: &str) -> Review {
        link_changes(db, src).unwrap();
        review(db, 1, "macos_fsevent").unwrap().unwrap()
    }
    #[test]
    fn stopped_session_and_new_competing_actions_are_removed() {
        let db = setup();
        assert_eq!(check(&db, "j").links.len(), 2);
        db.execute_batch(
            "INSERT INTO mac_observations VALUES(4,'','A','macos_logout',NULL,12,501,10,0,-2)",
        )
        .unwrap();
        assert_eq!(check(&db, "c").links.len(), 1);
        db.execute_batch("INSERT INTO mac_observations VALUES(6,'key','A','macos_file_truncate','123',99,501,10,0,16)").unwrap();
        let c = check(&db, "d");
        assert_eq!(c.confidence, "Unknown");
        assert!(c.links.is_empty());
    }
    #[test]
    fn path_alone_or_wrong_identifier_is_insufficient() {
        for changed in [
            "scope='B'",
            "path='Key'",
            "file_id='345'",
            "outcome=1",
            "mask=8",
            "file_id=NULL",
        ] {
            let db = setup();
            db.execute_batch(&format!(
                "UPDATE mac_observations SET {changed} WHERE event_id=2"
            ))
            .unwrap();
            assert_eq!(check(&db, "a").confidence, "Unknown");
        }
        let db = setup();
        db.execute_batch("INSERT INTO mac_observations SELECT 7,path,scope,kind,file_id,pid,uid,session,outcome,mask FROM mac_observations WHERE event_id=1").unwrap();
        assert_eq!(check(&db, "jj").confidence, "Unknown");
    }
    #[test]
    fn independent_log_requires_compatible_action_and_time() {
        let db = setup();
        db.execute_batch(
            "UPDATE mac_observations SET file_id=NULL;
            INSERT INTO mac_observations VALUES(5,'key','A','log',NULL,99,501,NULL,NULL,16)",
        )
        .unwrap();
        let review = check(&db, "l");
        assert_eq!(review.confidence, "Corroborated");
        assert_eq!(review.links.len(), 3);
        db.execute_batch(
            "UPDATE events SET timestamp_utc='2026-01-01 11:05:00.000000 UTC' WHERE id=5",
        )
        .unwrap();
        assert_eq!(check(&db, "l").confidence, "Unknown");
        assert_eq!(
            log_path("Modified /etc/sudoers").unwrap().0,
            "private/etc/sudoers"
        );
        assert!(log_path("Could not modify /etc/sudoers").is_none());
        assert!(path_key("a/../etc/sudoers").is_none());
    }
    #[test]
    fn export_requires_same_clock_thread_and_scope() {
        let db = setup();
        db.execute_batch("INSERT INTO mac_log_review VALUES(1,'A','boot','100','90','31',0,'estimate','basis',NULL,NULL),
          (5,'A','boot','100','90','31',1,NULL,NULL,NULL,NULL)").unwrap();
        crosscheck(&db, "l").unwrap();
        let c = || review(&db, 1, "macos_unified_log").unwrap().unwrap();
        assert_eq!(c().confidence, "Corroborated");
        assert_eq!(c().links.len(), 1);
        db.execute_batch("INSERT INTO mac_log_review SELECT 6,collection,boot,ticks,thread,pid,exported,NULL,NULL,NULL,NULL FROM mac_log_review WHERE event_id=5").unwrap();
        crosscheck(&db, "d").unwrap();
        assert_eq!(c().confidence, "Unknown");
        db.execute_batch("UPDATE mac_log_review SET collection='B' WHERE event_id=6; UPDATE mac_log_review SET thread='91' WHERE event_id=5;").unwrap();
        crosscheck(&db, "j").unwrap();
        assert_eq!(c().confidence, "Estimated");
        assert!(c().links.is_empty());
    }
}

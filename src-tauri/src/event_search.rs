//! Search event payload fields without putting scripts and command lines into
//! summaries, reports or the relationship graph.
use rusqlite::{params, Connection, OpenFlags};
use std::{
    path::Path,
    sync::{atomic::AtomicBool, Arc},
};

const FIELDS:&str="'DestinationIp','SourceIp','DestinationPort','SourcePort','DestinationHostname',
'SourceHostname','IpAddress','IpPort','SourceAddress','DestAddress','DestPort','ProcessGuid','ParentProcessGuid',
'Image','ImageLoaded','Application','TargetFilename','ParentImage','CommandLine','ParentCommandLine',
'ProcessId','ParentProcessId','Hashes','QueryName','QueryResults','TargetObject','TargetUserName',
'SubjectUserName','TargetLogonId','SubjectLogonId','ScriptBlockId','ScriptBlockText','Path','User'";

pub(crate) fn index(db: &Connection, source: &str) -> Result<(), String> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS event_payloads(event_id INTEGER PRIMARY KEY, search_text TEXT);
        CREATE TABLE IF NOT EXISTS indexed_event_logs(source_database TEXT PRIMARY KEY);",
    )
    .map_err(|e| e.to_string())?;
    db.execute(&format!("INSERT OR REPLACE INTO event_payloads(event_id,search_text)
        SELECT e.id,group_concat(j.atom,char(10)) FROM events e
        JOIN source.evtx_events v ON v.rowid=e.source_sql_rowid
        JOIN json_each(CASE WHEN json_valid(v.EventData) THEN v.EventData ELSE '{{}}' END) j
        WHERE e.source_database=?1 AND e.source_table='evtx_events' AND j.key IN ({FIELDS}) AND j.atom IS NOT NULL
        GROUP BY e.id"),[source]).map_err(|e|e.to_string())?;
    db.execute(
        "INSERT OR IGNORE INTO indexed_event_logs VALUES(?)",
        [source],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

// Older cases may have a mixture of old and newly parsed logs. Only scan
// unindexed, case-local parser databases and keep hits in this read session.
pub(crate) fn clause(
    db: &Connection,
    root: &str,
    term: &str,
    cancel: Option<&Arc<AtomicBool>>,
) -> Result<String, String> {
    if term.is_empty() || db.prepare("SELECT source_sql_rowid FROM events").is_err() {
        return Ok(String::new());
    }
    let indexed = db
        .prepare("SELECT event_id,search_text FROM event_payloads")
        .is_ok()
        && db
            .prepare("SELECT source_database FROM indexed_event_logs")
            .is_ok();
    let mut extra = String::new();
    let mut select="SELECT DISTINCT source_database FROM events WHERE artifact_type='evtx' AND source_table='evtx_events'".to_owned();
    if indexed {
        extra.push_str(" OR id IN (SELECT event_id FROM event_payloads WHERE search_text LIKE ?2)");
        select.push_str(
            " AND source_database NOT IN (SELECT source_database FROM indexed_event_logs)",
        );
    }
    let mut sources = db.prepare(&select).map_err(|e| e.to_string())?;
    let sources = sources
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(|e| e.to_string())?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|e| e.to_string())?;
    if sources.is_empty() {
        return Ok(extra);
    }
    let Ok(root) = Path::new(root).canonicalize() else {
        return Ok(extra);
    };
    let Ok(dir) = root.join("PROCESSED").canonicalize() else {
        return Ok(extra);
    };
    if !dir.starts_with(&root) {
        return Ok(extra);
    }
    db.execute_batch("CREATE TEMP TABLE prior_payload_hits(file TEXT, rid INTEGER, PRIMARY KEY(file,rid)) WITHOUT ROWID;")
        .map_err(|e|e.to_string())?;
    let mut save = db
        .prepare("INSERT OR IGNORE INTO prior_payload_hits VALUES(?,?)")
        .map_err(|e| e.to_string())?;
    let sql=format!("SELECT v.rowid FROM evtx_events v WHERE EXISTS(
        SELECT 1 FROM json_each(CASE WHEN json_valid(v.EventData) THEN v.EventData ELSE '{{}}' END) j
        WHERE j.key IN ({FIELDS}) AND j.atom LIKE ?)");
    for name in sources {
        let Ok(file) = Path::new(&name).canonicalize() else {
            continue;
        };
        if !file.starts_with(&dir) {
            continue;
        }
        let Ok(source) = Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_ONLY) else {
            continue;
        };
        if let Some(stop) = cancel.cloned() {
            source.progress_handler(
                10000,
                Some(move || stop.load(std::sync::atomic::Ordering::Relaxed)),
            );
        }
        let Ok(mut stmt) = source.prepare(&sql) else {
            continue;
        };
        let rows = stmt
            .query_map([format!("%{term}%")], |r| r.get::<_, i64>(0))
            .map_err(|e| e.to_string())?;
        for row in rows {
            save.execute(params![name, row.map_err(|e| e.to_string())?])
                .map_err(|e| e.to_string())?;
        }
    }
    extra.push_str(" OR (source_table='evtx_events' AND (source_database,source_sql_rowid) IN (SELECT file,rid FROM prior_payload_hits))");
    Ok(extra)
}

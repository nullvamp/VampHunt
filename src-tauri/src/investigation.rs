use rusqlite::{params, types::ValueRef, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

#[derive(Serialize)]
pub struct TimelineEvent {
    pub(crate) id: i64,
    timestamp_utc: Option<String>,
    artifact_type: String,
    event_type: String,
    host: Option<String>,
    user: Option<String>,
    path: Option<String>,
    process: Option<String>,
    summary: String,
    source_database: String,
    source_table: String,
    source_row_id: String,
}
#[derive(Deserialize)]
struct CellFilter {
    column: String,
    value: String,
    exclude: bool,
}
#[derive(Deserialize)]
struct EdgeFilter {
    relation: String,
    source_value: String,
    target_value: String,
}
#[derive(Deserialize, Default)]
pub struct EventFilter {
    search: String,
    artifact_type: Vec<String>,
    event_type: Vec<String>,
    host: Vec<String>,
    user: Vec<String>,
    from_utc: String,
    to_utc: String,
    page: usize,
    page_size: usize,
    #[serde(default)]
    sort: String,
    #[serde(default)]
    ascending: bool,
    #[serde(default)]
    cells: Vec<CellFilter>,
    lead: Option<i64>,
    edge: Option<EdgeFilter>,
}
#[derive(Serialize)]
pub struct EventPage {
    rows: Vec<TimelineEvent>,
    total: i64,
    page: usize,
    page_size: usize,
}
#[derive(Serialize)]
pub struct EventFilterOptions {
    artifact_types: Vec<String>,
    event_types: Vec<String>,
    hosts: Vec<String>,
    users: Vec<String>,
}
#[derive(Serialize)]
pub struct Relationship {
    pub(crate) source_type: String,
    pub(crate) source_value: String,
    pub(crate) target_type: String,
    pub(crate) target_value: String,
    pub(crate) relation: String,
    pub(crate) event_count: i64,
    pub(crate) first_seen: Option<String>,
    pub(crate) last_seen: Option<String>,
}
#[derive(Serialize)]
pub struct InvestigationOverview {
    pub(crate) events: i64,
    pub(crate) entities: i64,
    pub(crate) relationships: i64,
}
#[derive(Serialize)]
pub struct SourceRecord {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) mft: Option<MftDetail>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) review: Option<crate::mac_recovery::Review>,
    event_id: i64,
    database: String,
    pub(crate) table: String,
    row_reference: String,
    pub(crate) fields: BTreeMap<String, serde_json::Value>,
}

type Fields = BTreeMap<String, serde_json::Value>;

#[derive(Serialize)]
pub(crate) struct MftDetail {
    record: Fields,
    names: Vec<Fields>,
    streams: Vec<Fields>,
    source: Option<String>,
}

pub(crate) fn row_fields(row: &rusqlite::Row<'_>) -> rusqlite::Result<Fields> {
    let mut fields = Fields::new();
    for (index, name) in row.as_ref().column_names().into_iter().enumerate() {
        let value = match row.get_ref(index)? {
            ValueRef::Null => serde_json::Value::Null,
            ValueRef::Integer(v) if v.unsigned_abs() > 9_007_199_254_740_991 => {
                v.to_string().into()
            }
            ValueRef::Integer(v) => v.into(),
            ValueRef::Real(v) => serde_json::json!(v),
            ValueRef::Text(v) => String::from_utf8_lossy(v).into_owned().into(),
            ValueRef::Blob(v) => format!("<{} binary bytes>", v.len()).into(),
        };
        fields.insert(name.to_owned(), value);
    }
    Ok(fields)
}

// Enrich only the opened event. An alternate name must use its own $FN dates,
// and the record number alone is not unique across volumes.
fn mft_detail(
    db: &Connection,
    fields: &Fields,
    table: &str,
    rowid: i64,
) -> rusqlite::Result<Option<MftDetail>> {
    let (Some(id), Some(volume)) = (
        fields.get("record_number").and_then(|v| v.as_i64()),
        fields.get("volume_letter").and_then(|v| v.as_str()),
    ) else {
        return Ok(None);
    };
    if db.prepare("SELECT is_primary FROM mft_file_names").is_err() {
        return Ok(None);
    }
    let record = if table == "mft_records" {
        fields.clone()
    } else {
        db.query_row(
            "SELECT * FROM mft_records WHERE record_number=? AND volume_letter=?",
            params![id, volume],
            row_fields,
        )?
    };
    let mut names = db.prepare(
        "SELECT n.*, (n.rowid=?3) AS selected FROM mft_file_names n
        WHERE record_number=?1 AND volume_letter=?2 ORDER BY is_primary DESC,n.rowid",
    )?;
    let names = names
        .query_map(
            params![id, volume, (table == "mft_file_names").then_some(rowid)],
            row_fields,
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let streams = if db
        .prepare("SELECT stream_rowid FROM mft_zone_identifiers")
        .is_ok()
    {
        "SELECT d.*, (d.rowid=?3) AS selected, z.attribute_id,z.zone_id,z.host_url,z.referrer_url,
         z.zone_text,z.status AS zone_status,z.source_path,z.sha256 FROM mft_data_attributes d
         LEFT JOIN mft_zone_identifiers z ON z.stream_rowid=d.rowid
         WHERE d.record_number=?1 AND d.volume_letter=?2 AND d.attribute_name<>'' ORDER BY d.rowid"
    } else {
        "SELECT d.*, (d.rowid=?3) AS selected FROM mft_data_attributes d
         WHERE record_number=?1 AND volume_letter=?2 AND attribute_name<>'' ORDER BY d.rowid"
    };
    let streams = db
        .prepare(streams)?
        .query_map(
            params![
                id,
                volume,
                (table == "mft_data_attributes").then_some(rowid)
            ],
            row_fields,
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let source = db
        .query_row("SELECT source_path FROM mft_source LIMIT 1", [], |r| {
            r.get(0)
        })
        .ok();
    Ok(Some(MftDetail {
        record,
        names,
        streams,
        source,
    }))
}

pub(crate) fn database(case_path: &str) -> Result<Connection, String> {
    let root = Path::new(case_path)
        .canonicalize()
        .map_err(|_| "Open a valid case first.".to_string())?;
    let directory = root
        .join("DATABASE")
        .canonicalize()
        .map_err(|_| "The case database directory is unavailable.".to_string())?;
    if !directory.starts_with(&root) {
        return Err("The case database directory points outside this case.".into());
    }
    let path = crate::paths::case_database(&root)?;
    if !path.is_file() {
        return Err("No normalized evidence exists in this case yet.".into());
    }
    let path = path
        .canonicalize()
        .map_err(|_| "The case database is unavailable.".to_string())?;
    if !path.starts_with(directory) {
        return Err("The case database points outside this case.".into());
    }
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| e.to_string())?;
    crate::event_time::register(&db)?;
    Ok(db)
}

pub fn investigation_overview(case_path: String) -> Result<InvestigationOverview, String> {
    let db = database(&case_path)?;
    Ok(InvestigationOverview {
        events: db
            .query_row("SELECT count(*) FROM events", [], |r| r.get(0))
            .map_err(|e| e.to_string())?,
        entities: db
            .query_row("SELECT count(*) FROM entities", [], |r| r.get(0))
            .map_err(|e| e.to_string())?,
        relationships: db
            .query_row("SELECT count(*) FROM relationships", [], |r| r.get(0))
            .map_err(|e| e.to_string())?,
    })
}

pub fn timeline_events(
    case_path: String,
    search: String,
    limit: usize,
) -> Result<Vec<TimelineEvent>, String> {
    let db = database(&case_path)?;
    let pattern = format!("%{}%", search);
    let max = limit.clamp(1, 2000) as i64;
    let clock = crate::event_time::column(&db);
    let extra = crate::event_search::clause(&db, &case_path, &search, None)?;
    let mut stmt=db.prepare(&format!("SELECT id,timestamp_utc,artifact_type,event_type,host,user,path,process,summary,source_database,source_table,source_row_id FROM events WHERE ?1='' OR summary LIKE ?2 OR coalesce(host,'') LIKE ?2 OR coalesce(user,'') LIKE ?2 OR coalesce(path,'') LIKE ?2 OR coalesce(process,'') LIKE ?2 OR event_type LIKE ?2 OR artifact_type LIKE ?2 {extra} ORDER BY {clock} DESC,id DESC LIMIT ?3")).map_err(|e|e.to_string())?;
    let result = stmt
        .query_map(params![search, pattern, max], |r| {
            Ok(TimelineEvent {
                id: r.get(0)?,
                timestamp_utc: r.get(1)?,
                artifact_type: r.get(2)?,
                event_type: r.get(3)?,
                host: r.get(4)?,
                user: r.get(5)?,
                path: r.get(6)?,
                process: r.get(7)?,
                summary: r.get(8)?,
                source_database: r.get(9)?,
                source_table: r.get(10)?,
                source_row_id: r.get(11)?,
            })
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string());
    result
}

fn event_column(name: &str, clock: &'static str) -> Result<&'static str, String> {
    Ok(match name {
        "time" => clock,
        "type" => "event_type",
        "host" => "host",
        "user" => "user",
        "process" => "process",
        "path" => "path",
        "summary" => "summary",
        "source" => "source_table",
        _ => return Err("Unknown event column.".into()),
    })
}
pub(crate) fn event_query(
    db: &Connection,
    case_path: &str,
    filter: EventFilter,
    cancelled: Option<&Arc<AtomicBool>>,
) -> Result<(String, String, Vec<String>), String> {
    let mut clauses = Vec::<String>::new();
    let mut values = Vec::<String>::new();
    if !filter.search.trim().is_empty() {
        let extra = crate::event_search::clause(db, case_path, filter.search.trim(), cancelled)?;
        clauses.push(format!("(summary LIKE ? OR coalesce(host,'') LIKE ? OR coalesce(user,'') LIKE ? OR coalesce(path,'') LIKE ? OR coalesce(process,'') LIKE ? OR event_type LIKE ? OR artifact_type LIKE ? {extra})"));
        let value = format!("%{}%", filter.search.trim());
        values.extend(std::iter::repeat_n(value, 7));
    }
    for (column, selected) in [
        ("artifact_type", filter.artifact_type),
        ("event_type", filter.event_type),
        ("host", filter.host),
        ("user", filter.user),
    ] {
        if !selected.is_empty() {
            clauses.push(format!(
                "{column} IN ({})",
                std::iter::repeat_n("?", selected.len())
                    .collect::<Vec<_>>()
                    .join(",")
            ));
            values.extend(selected);
        }
    }
    let clock = crate::event_time::column(db);
    if !filter.from_utc.trim().is_empty() {
        clauses.push(format!("{clock} >= CAST(? AS INTEGER)"));
        values.push(crate::event_time::bound(&filter.from_utc, false)?.to_string());
    }
    if !filter.to_utc.trim().is_empty() {
        clauses.push(format!("{clock} <= CAST(? AS INTEGER)"));
        values.push(crate::event_time::bound(&filter.to_utc, true)?.to_string());
    }
    if filter.cells.len() > 32 {
        return Err("Use up to 32 exact filters.".into());
    }
    for cell in filter.cells {
        let column = event_column(&cell.column, "timestamp_utc")?;
        // Preserve missing values when excluding a particular value.
        let operator = if cell.exclude { "IS NOT" } else { "IS" };
        clauses.push(format!("{column} {operator} ?"));
        values.push(cell.value);
    }
    if let Some(id) = filter.lead {
        clauses.push("id IN (SELECT event_id FROM detection_lead_events WHERE lead_id=?)".into());
        values.push(id.to_string());
    }
    if let Some(edge) = filter.edge {
        // Mirror the normalization predicates. Raw parser aggregates do not
        // imply a one-to-one link to a normalized event.
        clauses.push(match edge.relation.as_str() {
            "logged_on" => "event_type IN ('remote_logon','logon_success') AND lower(user)=lower(?) AND lower(host)=lower(?)",
            "referenced" => "lower(process)=lower(?) AND lower(path)=lower(?)",
            "network_usage" => "event_type='srum_network' AND user=? AND coalesce(path,process)=?",
            "saved_rdp_target" => "artifact_type IN ('rdp_history','rdp_server') AND user=? AND host=?",
            "profile_references" => "source_table='registry_history' AND user=? AND path=?",
            "profile_contains" => "source_table IN ('powershell_history','browser_visits','browser_items') AND user=? AND path=?",
            _ => return Err("This connection has no direct event mapping.".into())
        }.into());
        values.extend([edge.source_value, edge.target_value]);
    }
    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", clauses.join(" AND "))
    };
    let sort = if filter.sort.is_empty() {
        "time"
    } else {
        &filter.sort
    };
    let key = event_column(sort, clock)?;
    let direction = if filter.ascending { "ASC" } else { "DESC" };
    let order = if sort == "time" {
        format!("{key} {direction} NULLS LAST,id {direction}")
    } else {
        format!("{key} COLLATE NOCASE {direction} NULLS LAST,id {direction}")
    };
    Ok((where_sql, order, values))
}

pub fn explore_events(
    case_path: String,
    filter: EventFilter,
    cancelled: Arc<AtomicBool>,
) -> Result<EventPage, String> {
    let mut connection = database(&case_path)?;
    let stop = cancelled.clone();
    connection.progress_handler(10_000, Some(move || stop.load(Ordering::Relaxed)));
    // A parser may commit while this page is loading. Keep count and rows on
    // the same snapshot and release the read transaction when the page returns.
    let db = connection.transaction().map_err(|e| e.to_string())?;
    let page_size = filter.page_size.clamp(25, 500);
    let page = filter.page;
    let (where_sql, order, values) = event_query(&db, &case_path, filter, Some(&cancelled))?;
    let total: i64 = db
        .query_row(
            &format!("SELECT count(*) FROM events{where_sql}"),
            rusqlite::params_from_iter(values.iter()),
            |row| row.get(0),
        )
        .map_err(|e| e.to_string())?;
    let page = page.min((total as usize).saturating_sub(1) / page_size);
    let offset = page.saturating_mul(page_size);
    if offset >= total as usize {
        return Ok(EventPage {
            rows: Vec::new(),
            total,
            page,
            page_size,
        });
    }
    // DESC already puts NULL dates last. The extra IS NULL sort key forced a
    // full scan and temporary sort instead of a reverse idx_events_ticks walk.
    let sql=format!("SELECT id,timestamp_utc,artifact_type,event_type,host,user,path,process,summary,source_database,source_table,source_row_id FROM events{where_sql} ORDER BY {order} LIMIT ? OFFSET ?");
    let mut query_values = values;
    query_values.push(page_size.to_string());
    query_values.push(offset.to_string());
    let mut stmt = db.prepare(&sql).map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(query_values.iter()), |r| {
            Ok(TimelineEvent {
                id: r.get(0)?,
                timestamp_utc: r.get(1)?,
                artifact_type: r.get(2)?,
                event_type: r.get(3)?,
                host: r.get(4)?,
                user: r.get(5)?,
                path: r.get(6)?,
                process: r.get(7)?,
                summary: r.get(8)?,
                source_database: r.get(9)?,
                source_table: r.get(10)?,
                source_row_id: r.get(11)?,
            })
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    Ok(EventPage {
        rows,
        total,
        page,
        page_size,
    })
}

fn distinct_values(db: &Connection, column: &str, limit: usize) -> Result<Vec<String>, String> {
    let column = match column {
        "artifact_type" => "artifact_type",
        "event_type" => "event_type",
        "host" => "host",
        "user" => "user",
        _ => return Err("Unsupported filter field.".into()),
    };
    let sql=format!("SELECT DISTINCT {column} FROM events WHERE {column} IS NOT NULL AND {column}<>'' ORDER BY {column} COLLATE NOCASE LIMIT ?1");
    let mut statement = db.prepare(&sql).map_err(|e| e.to_string())?;
    let rows = statement
        .query_map([limit as i64], |row| row.get(0))
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())
}

pub fn event_filter_options(case_path: String) -> Result<EventFilterOptions, String> {
    let db = database(&case_path)?;
    Ok(EventFilterOptions {
        artifact_types: distinct_values(&db, "artifact_type", 200)?,
        event_types: distinct_values(&db, "event_type", 500)?,
        hosts: distinct_values(&db, "host", 1000)?,
        users: distinct_values(&db, "user", 1000)?,
    })
}

pub fn relationship_edges(case_path: String, limit: usize) -> Result<Vec<Relationship>, String> {
    let db = database(&case_path)?;
    let mut stmt=db.prepare("SELECT source_type,source_value,target_type,target_value,relation,event_count,first_seen,last_seen FROM relationships ORDER BY event_count DESC LIMIT ?1").map_err(|e|e.to_string())?;
    let result = stmt
        .query_map([limit.clamp(1, 1000) as i64], |r| {
            Ok(Relationship {
                source_type: r.get(0)?,
                source_value: r.get(1)?,
                target_type: r.get(2)?,
                target_value: r.get(3)?,
                relation: r.get(4)?,
                event_count: r.get(5)?,
                first_seen: r.get(6)?,
                last_seen: r.get(7)?,
            })
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string());
    result
}

fn allowed_source_table(table: &str) -> bool {
    matches!(
        table,
        "evtx_events"
            | "macos_records"
            | "macos_activity"
            | "macos_startup"
            | "macos_files"
            | "macos_network"
            | "macos_access"
            | "macos_apps"
            | "macos_web"
            | "linux_auth"
            | "linux_audit"
            | "linux_journal"
            | "linux_journal_containers"
            | "linux_packages"
            | "linux_network"
            | "linux_access"
            | "linux_sessions"
            | "linux_processes"
            | "linux_sockets"
            | "linux_cgroups"
            | "linux_container_logs"
            | "linux_containers"
            | "linux_mounts"
            | "linux_persistence"
            | "linux_files"
            | "linux_system"
            | "linux_activity"
            | "scheduled_tasks"
            | "powershell_history"
            | "browser_context"
            | "browser_visits"
            | "browser_downloads"
            | "registry_activity"
            | "registry_history"
            | "registry_services"
            | "registry_usb"
            | "registry_networks"
            | "registry_signatures"
            | "browser_items"
            | "wmi_subscriptions"
            | "ntfs_log_records"
            | "defender_history"
            | "journal_extents"
            | "prefetch_data"
            | "mft_records"
            | "mft_file_names"
            | "mft_data_attributes"
            | "journal_events"
            | "registry_values"
            | "amcache_entries"
            | "amcache_inventory"
            | "shimcache_entries"
            | "srum_records"
            | "search_items"
            | "search_gathered"
            | "timeline_activity"
            | "pca_records"
            | "wer_reports"
            | "recycle_bin_entries"
            | "LNK_Files"
            | "Automatic_JumpLists"
            | "Custom_JumpLists"
    )
}

pub fn event_source_record(case_path: String, event_id: i64) -> Result<SourceRecord, String> {
    let root = Path::new(&case_path)
        .canonicalize()
        .map_err(|_| "Open a valid case first.".to_string())?;
    let case_db = database(&case_path)?;
    let(database_path,table,row_reference,rowid):(String,String,String,Option<i64>)=case_db.query_row("SELECT source_database,source_table,source_row_id,source_sql_rowid FROM events WHERE id=?1",[event_id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).map_err(|_|"Event not found.".to_string())?;
    if !allowed_source_table(&table) {
        return Err("The source table is not approved for inspection.".into());
    }
    let source = Path::new(&database_path)
        .canonicalize()
        .map_err(|_| "The original parser database is unavailable.".to_string())?;
    let processed = root
        .join("PROCESSED")
        .canonicalize()
        .map_err(|_| "The case processed directory is unavailable.".to_string())?;
    if !source.starts_with(processed) {
        return Err("The source database is outside this case.".into());
    }
    let rowid = rowid.ok_or_else(|| {
        "This event predates source-row inspection. Reparse the artifact to enable it.".to_string()
    })?;
    let db = Connection::open_with_flags(&source, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| e.to_string())?;
    let sql = match table.as_str(){
        "registry_values" if db.prepare("SELECT key_written_utc FROM registry_keys").is_ok() =>
            "SELECT v.*,k.key_written_utc FROM registry_values v LEFT JOIN registry_keys k
                ON k.hive=v.Hive AND k.key_path=v.KeyPath WHERE v.rowid=?1".to_owned(),
        "macos_activity" if db.prepare("SELECT activity_row FROM macos_access").is_ok() =>
            "SELECT a.*,j.job_label,j.domain,j.domain_uid,j.child_pid,j.launch_state,j.child_name,j.launch_reason,
             s.security_type,s.security_path,s.security_status,s.security_code,
             x.kind AS access_kind,x.account,x.target_user,x.peer,x.port,x.method,x.fingerprint,x.program,x.terminal,x.setting
             FROM macos_activity a LEFT JOIN macos_launchd j ON j.activity_row=a.rowid
             LEFT JOIN macos_security_log s ON s.activity_row=a.rowid LEFT JOIN macos_access x ON x.activity_row=a.rowid WHERE a.rowid=?1".to_owned(),
        "macos_activity" if db.prepare("SELECT activity_row FROM macos_security_log").is_ok() =>
            "SELECT a.*,j.job_label,j.domain,j.domain_uid,j.child_pid,j.launch_state,j.child_name,j.launch_reason,
             s.security_type,s.security_path,s.security_status,s.security_code FROM macos_activity a
             LEFT JOIN macos_launchd j ON j.activity_row=a.rowid LEFT JOIN macos_security_log s ON s.activity_row=a.rowid WHERE a.rowid=?1".to_owned(),
        "macos_activity" if db.prepare("SELECT activity_row FROM macos_launchd").is_ok() =>
            "SELECT a.*,j.job_label,j.domain,j.domain_uid,j.child_pid,j.launch_state,j.child_name,j.launch_reason
             FROM macos_activity a LEFT JOIN macos_launchd j ON j.activity_row=a.rowid WHERE a.rowid=?1".to_owned(),
        "mft_records" if db.prepare("SELECT is_primary FROM mft_file_names").is_ok() =>
            "SELECT r.*,n.parent_record,n.parent_sequence,n.namespace,n.created AS filename_created,n.modified AS filename_modified,
                 n.accessed AS filename_accessed,n.mft_modified AS filename_mft_modified,
                 (SELECT group_concat(attribute_name,', ') FROM mft_data_attributes d WHERE d.record_number=r.record_number AND d.volume_letter=r.volume_letter AND attribute_name<>'') AS named_streams
             FROM mft_records r LEFT JOIN mft_file_names n ON r.record_number=n.record_number AND r.volume_letter=n.volume_letter AND n.is_primary=1 WHERE r.rowid=?1".to_owned(),
        "journal_events" if db.prepare("SELECT path_status FROM journal_paths").is_ok() =>
            "SELECT j.*,p.reconstructed_path,p.path_status,s.mft_path FROM journal_events j LEFT JOIN journal_paths p USING(volume_letter,usn) LEFT JOIN journal_source s ON 1 WHERE j.rowid=?1".to_owned(),
        _=>format!("SELECT * FROM \"{table}\" WHERE rowid=?1"),
    };
    let mut stmt = db.prepare(&sql).map_err(|e| e.to_string())?;
    let mut fields = stmt
        .query_row([rowid], row_fields)
        .map_err(|e| format!("Could not read the original source row: {e}"))?;
    let mft = if matches!(
        table.as_str(),
        "mft_records" | "mft_file_names" | "mft_data_attributes"
    ) {
        mft_detail(&db, &fields, &table, rowid)
            .map_err(|e| format!("Could not load MFT details: {e}"))?
    } else {
        None
    };
    if table == "linux_journal"
        && db
            .prepare("SELECT entry_no FROM linux_journal_containers")
            .is_ok()
    {
        let mut query=db.prepare("SELECT container_id,container_name,image FROM linux_journal_containers WHERE entry_no=?1").map_err(|e|e.to_string())?;
        if let Some(row) = query
            .query([rowid])
            .map_err(|e| e.to_string())?
            .next()
            .map_err(|e| e.to_string())?
        {
            for (i, key) in ["container_id", "container_name", "image"]
                .iter()
                .enumerate()
            {
                if let Ok(value) = row.get::<_, String>(i) {
                    fields.insert((*key).into(), value.into());
                }
            }
        };
    }
    if fields.contains_key("container_id") && table.starts_with("linux_") {
        if let Some(check) = crate::container_evidence::check(
            &case_db,
            &database_path,
            fields["container_id"].as_str(),
        )
        .map_err(|e| e.to_string())?
        {
            fields.insert("identity_confidence".into(), check.status.into());
            fields.insert("identity_checks".into(), check.reason.into());
            if let Some(id) = check.inferred {
                fields.insert("inferred_id".into(), id.into());
            }
        }
    }
    if table == "macos_activity" {
        // This detail table is optional in older investigations.
        if let Ok(mut q)=db.prepare("SELECT kind,disk,mount_path,transport,serial,vendor_id,product_id FROM macos_network WHERE activity_row=?1") {
            let mut rows=q.query([rowid]).map_err(|e|e.to_string())?;
            if let Some(row)=rows.next().map_err(|e|e.to_string())?{
                for (i,key) in ["network_kind","disk","mount_path","transport","serial","vendor_id","product_id"].iter().enumerate(){
                    if let Ok(value)=row.get::<_,String>(i){fields.insert((*key).into(),value.into());}
                }
            }
        }
    }
    let review = if table == "macos_files" {
        crate::mac_files::review(&case_db, event_id).map_err(|e| e.to_string())?
    } else if table == "macos_network" || fields.contains_key("network_kind") {
        crate::mac_network::review(&case_db, event_id).map_err(|e| e.to_string())?
    } else if table == "macos_access" || fields.get("access_kind").is_some_and(|v| v.is_string()) {
        crate::mac_access::review(&case_db, event_id).map_err(|e| e.to_string())?
    } else if table == "macos_apps"
        || (table == "macos_activity" && fields.get("security_type").is_some_and(|v| v.is_string()))
    {
        crate::mac_apps::review(&case_db, event_id).map_err(|e| e.to_string())?
    } else if matches!(
        table.as_str(),
        "browser_context" | "browser_visits" | "browser_downloads"
    ) {
        crate::normalize::browser::review(&case_db, event_id).map_err(|e| e.to_string())?
    } else if table == "macos_activity"
        || table == "macos_records"
        || table == "macos_startup"
        || table == "macos_web"
    {
        crate::mac_recovery::review(
            &case_db,
            event_id,
            fields
                .get("kind")
                .and_then(|v| v.as_str())
                .unwrap_or_default(),
        )
        .map_err(|e| e.to_string())?
    } else {
        None
    };
    Ok(SourceRecord {
        mft,
        review,
        event_id,
        database: crate::paths::display(&source),
        table,
        row_reference,
        fields,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn explorer_pages_stay_stable_and_search_cancellation_is_read_only() {
        let root = std::env::temp_dir().join(format!("vamphunt-pages-{}", std::process::id()));
        std::fs::create_dir_all(root.join("DATABASE")).unwrap();
        let db = Connection::open(root.join("DATABASE/vamphunt.db")).unwrap();
        db.execute_batch(
            "CREATE TABLE events(id INTEGER PRIMARY KEY,timestamp_utc TEXT,artifact_type TEXT,
             event_type TEXT,host TEXT,user TEXT,path TEXT,process TEXT,summary TEXT,
             source_database TEXT,source_table TEXT,source_row_id TEXT);
             CREATE INDEX idx_events_time ON events(timestamp_utc);
             WITH RECURSIVE rows(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM rows WHERE i<5000)
             INSERT INTO events SELECT i, CASE WHEN i<=50 THEN '2026-12-19' END,
             'evtx','login',CASE WHEN i<10 THEN 'alpha' ELSE 'beta' END,NULL,NULL,NULL,
             'login event','example.db','evtx_events',i FROM rows;",
        )
        .unwrap();
        let read = |page, search: &str, host: Vec<String>, stop| {
            explore_events(
                root.display().to_string(),
                EventFilter {
                    page,
                    page_size: 25,
                    search: search.into(),
                    host,
                    ..Default::default()
                },
                Arc::new(AtomicBool::new(stop)),
            )
        };
        let sorted = explore_events(
            root.display().to_string(),
            EventFilter {
                sort: "source".into(),
                ascending: true,
                cells: vec![CellFilter {
                    column: "host".into(),
                    value: "alpha".into(),
                    exclude: true,
                }],
                ..Default::default()
            },
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        assert_eq!(sorted.total, 4991);
        assert_eq!(sorted.rows[0].id, 10);
        assert!(event_column("id DESC", "clock").is_err());
        db.execute_batch("CREATE TABLE detection_lead_events(lead_id INTEGER,event_id INTEGER); INSERT INTO detection_lead_events VALUES(10,45),(10,70)").unwrap();
        let hits = explore_events(
            root.display().to_string(),
            EventFilter {
                lead: Some(10),
                ..Default::default()
            },
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        assert_eq!(hits.total, 2);
        db.execute_batch("UPDATE events SET event_type='logon_success',user='IR Team' WHERE id=2;")
            .unwrap();
        let branch = explore_events(
            root.display().to_string(),
            EventFilter {
                edge: Some(EdgeFilter {
                    relation: "logged_on".into(),
                    source_value: "ir team".into(),
                    target_value: "ALPHA".into(),
                }),
                ..Default::default()
            },
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        assert_eq!(branch.total, 1);
        assert_eq!(branch.rows[0].id, 2);
        db.execute_batch("UPDATE events SET event_type='login',user=NULL WHERE id=2;")
            .unwrap();
        let first = read(0, "", vec![], false).unwrap();
        assert_eq!(first.total, 5000);
        assert_eq!(first.rows[0].id, 50);
        assert_eq!(read(1, "", vec![], false).unwrap().rows[0].id, 25);
        assert_eq!(read(2, "", vec![], false).unwrap().rows[0].id, 5000);
        assert_eq!(
            read(0, "login", vec!["alpha".into()], false).unwrap().total,
            9
        );
        assert_eq!(read(0, "evtx", vec![], false).unwrap().total, 5000);
        db.execute(
            "UPDATE events SET event_type='socket_holder' WHERE id=1",
            [],
        )
        .unwrap();
        assert_eq!(read(0, "socket_holder", vec![], false).unwrap().total, 1);
        assert_eq!(
            timeline_events(root.display().to_string(), "socket_holder".into(), 25)
                .unwrap()
                .len(),
            1
        );
        assert!(read(0, "missing", vec![], true).is_err());
        assert_eq!(read(0, "missing", vec![], false).unwrap().total, 0);
        assert_eq!(read(0, "", vec![], false).unwrap().total, 5000);
        drop(db);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn old_and_new_cases_match_the_same_minute_and_search_raw_evtx() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir(root.join("DATABASE")).unwrap();
        std::fs::create_dir(root.join("PROCESSED")).unwrap();
        let path = root.join("DATABASE/vamphunt.db");
        let src = root.join("PROCESSED/old.db");
        Connection::open(&src)
            .unwrap()
            .execute_batch(
                r#"CREATE TABLE evtx_events(EventData TEXT);
            INSERT INTO evtx_events VALUES('{"DestinationIp":"192.0.2.4"}')"#,
            )
            .unwrap();
        let db = Connection::open(&path).unwrap();
        db.execute_batch("CREATE TABLE events(id INTEGER PRIMARY KEY,timestamp_utc TEXT,artifact_type TEXT,
            event_type TEXT,host TEXT,user TEXT,path TEXT,process TEXT,summary TEXT,
            source_database TEXT,source_table TEXT,source_row_id TEXT,source_sql_rowid INTEGER);
            INSERT INTO events VALUES
            (1,'2025-02-27 16:00:59.9999999 UTC','usn','file_change',NULL,NULL,NULL,NULL,'renamed','d','journal_events','1',1),
            (2,'2025-02-27T19:00:00+03:00','evtx','windows_event',NULL,NULL,NULL,NULL,'connection','d','evtx_events','2',1),
            (3,'2025-02-28 01:21:30 UTC','mft','file_modified',NULL,NULL,NULL,NULL,'file','d','mft_records','3',1),
            (4,NULL,'evtx','windows_event',NULL,NULL,NULL,NULL,'other','d','evtx_events','4',2);").unwrap();
        db.execute(
            "UPDATE events SET source_database=? WHERE id=2",
            [src.display().to_string()],
        )
        .unwrap();
        let read = |s: &str| {
            explore_events(
                root.display().to_string(),
                EventFilter {
                    from_utc: "2025-02-27T16:00".into(),
                    to_utc: "2025-02-27T16:00".into(),
                    search: s.into(),
                    ..Default::default()
                },
                Arc::new(AtomicBool::new(false)),
            )
            .unwrap()
            .rows
            .into_iter()
            .map(|r| r.id)
            .collect::<Vec<_>>()
        };
        for indexed in [false, true] {
            if indexed {
                crate::event_time::register(&db).unwrap();
                crate::event_time::index(&db).unwrap();
                db.execute("ATTACH DATABASE ? AS source", [src.display().to_string()])
                    .unwrap();
                crate::event_search::index(&db, &src.display().to_string()).unwrap();
            }
            assert_eq!(read(""), [1, 2]);
            assert_eq!(read("192.0.2.4"), [2]);
            assert_eq!(read("192.0.2.5"), Vec::<i64>::new());
        }
    }
    #[test]
    fn source_tables_are_restricted() {
        assert!(allowed_source_table("evtx_events"));
        assert!(!allowed_source_table("sqlite_master; DROP TABLE events"));
    }
}

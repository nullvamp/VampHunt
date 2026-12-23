//! Cross-check only the identity. Never infer a privilege, message time,
// execution or container state from a different file.
use rusqlite::{params, Connection, OptionalExtension, Result};

pub(crate) struct Check {
    pub status: &'static str,
    pub reason: String,
    pub inferred: Option<String>,
}

pub(crate) fn index(
    db: &Connection,
    parser: &str,
    source: &str,
    context: Option<&crate::linux_context::Summary>,
    logs: bool,
    metadata: bool,
) -> Result<()> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS container_sources(
        database_path TEXT,scope TEXT,identity TEXT,family TEXT,file TEXT,isolated INTEGER,
        PRIMARY KEY(database_path,identity,family)) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS idx_container_sources ON container_sources(scope,identity,family);
        CREATE TABLE IF NOT EXISTS container_recovery(
        database_path TEXT PRIMARY KEY,file TEXT,incomplete INTEGER,skipped INTEGER,damaged_tail INTEGER,
        undated INTEGER,assembled INTEGER,unmatched INTEGER);
        CREATE TABLE IF NOT EXISTS pod_copies(
        database_path TEXT PRIMARY KEY,scope TEXT,namespace TEXT,pod TEXT,container TEXT,
        uid TEXT,identity TEXT,signature TEXT,file TEXT);
        CREATE INDEX IF NOT EXISTS idx_pod_copies ON pod_copies(scope,namespace,pod,container,signature);")?;
    let mixed = context.is_some_and(|c| c.mixed_hosts);
    let query=match parser{
        "linux-processes"=>"SELECT ?1,scope,container_id,'Process group',min(source_path),?2 FROM source.linux_cgroups GROUP BY scope,container_id",
        "linux-container"=>"SELECT ?1,scope,coalesce(container_id,''),'Docker settings',source_path,?2 FROM source.linux_containers GROUP BY scope,container_id",
        "linux-container-log"=>"SELECT ?1,scope,coalesce(container_id,''),'Container log',source_path,?2 FROM source.linux_container_logs LIMIT 1",
        _=>"SELECT ?1,scope,container_id,'System journal',source_path,?2 FROM source.linux_journal_containers GROUP BY scope,container_id",
    };
    let journal = matches!(parser, "linux-auth" | "linux-journal");
    let mut isolate = mixed;
    if journal {
        if !db.query_row(
            "SELECT EXISTS(SELECT 1 FROM source.linux_journal_containers)",
            [],
            |r| r.get::<_, bool>(0),
        )? {
            return Ok(());
        }
        let host = context.and_then(|c| c.host.as_deref());
        isolate |= db.query_row(
            "SELECT count(DISTINCT lower(host))>1 OR coalesce(max(host<>?1 COLLATE NOCASE),0)
            FROM source.linux_journal_containers",
            [host],
            |r| r.get::<_, bool>(0),
        )?;
    }
    db.execute(
        &format!("INSERT OR REPLACE INTO container_sources {query}"),
        params![source, isolate],
    )?;
    if metadata {
        db.execute("INSERT OR REPLACE INTO container_recovery
            SELECT ?1,(SELECT source_path FROM source.linux_containers LIMIT 1),partial,skipped,damaged_tail,0,0,0
            FROM source.linux_container_recovery WHERE partial+skipped+damaged_tail>0",[source])?;
    }
    if logs {
        db.execute("INSERT OR REPLACE INTO container_recovery
            SELECT ?1,(SELECT source_path FROM source.linux_container_logs LIMIT 1),0,skipped,0,undated,assembled,unmatched_parts
            FROM source.linux_log_recovery WHERE skipped+undated+assembled+unmatched_parts>0",[source])?;
        if !mixed {
            db.execute("INSERT OR REPLACE INTO pod_copies
                SELECT ?1,l.scope,l.namespace,l.pod,l.container,l.pod_uid,l.container_id,s.signature,l.source_path
                FROM source.linux_log_signature s CROSS JOIN source.linux_container_logs l
                WHERE l.namespace IS NOT NULL LIMIT 1",[source])?;
        }
    }
    if journal {
        if parser == "linux-journal" {
            db.execute("UPDATE events AS e SET summary=e.summary||' - container '||
                (SELECT container_id FROM source.linux_journal_containers WHERE entry_no=e.source_sql_rowid)
                WHERE e.source_database=?1 AND e.source_table='linux_journal' AND e.source_sql_rowid IN
                (SELECT entry_no FROM source.linux_journal_containers) AND instr(e.summary,' - container ')=0",[source])?;
        }
        db.execute("INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
            SELECT 'container',container_id||' @ '||coalesce(?1,scope),'journal file',source_path,'journal_reference',
            min(time_utc),max(time_utc),count(*) FROM source.linux_journal_containers GROUP BY scope,container_id,source_path",
            [isolate.then_some(source)])?;
    }
    Ok(())
}

// Require one UID and one ID among ALL matching copies. A later conflicting
// import automatically withdraws an inference without changing source data.
fn pod_match(db: &Connection, source: &str) -> Result<Option<(String, String)>> {
    db.query_row(
        "SELECT min(b.identity),min(CASE WHEN b.identity IS NOT NULL THEN b.file END)
        FROM pod_copies a JOIN pod_copies b USING(scope,namespace,pod,container,signature)
        WHERE a.database_path=?1 AND a.uid IS NOT NULL
        HAVING count(DISTINCT b.identity)=1 AND count(DISTINCT b.uid)=1",
        [source],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
}

fn unresolved(reason: &str) -> Check {
    Check {
        status: "Unresolved",
        reason: reason.into(),
        inferred: None,
    }
}

pub(crate) fn check(db: &Connection, source: &str, id: Option<&str>) -> Result<Option<Check>> {
    if !db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='container_sources')",[],|r|r.get::<_,bool>(0))?{return Ok(None)}
    let Some((scope,isolated))=db.query_row(
        "SELECT scope,isolated FROM container_sources WHERE database_path=?1 AND identity=?2 LIMIT 1",
        params![source,id.unwrap_or("")],|r|Ok((r.get::<_,String>(0)?,r.get::<_,bool>(1)?))).optional()? else{return Ok(None)};
    if isolated {
        return Ok(Some(unresolved(
            "Host information conflicts. No cross-file link was made.",
        )));
    }
    let Some(id) = id else {
        if let Some((candidate, path)) = pod_match(db, source)? {
            return Ok(Some(Check{status:"Inferred",reason:format!("The same host, namespace, pod, container and complete log sequence match one container ID in {}. The pod file has no recorded ID.",crate::paths::readable(&path)),inferred:Some(candidate)}));
        }
        return Ok(Some(unresolved(
            "No full ID or unique matching copy. The original record is preserved.",
        )));
    };
    let mut q=db.prepare("SELECT family,min(file) FROM container_sources WHERE scope=?1 AND identity=?2 AND isolated=0 GROUP BY family ORDER BY family")?;
    let evidence = q
        .query_map(params![scope, id], |r| {
            Ok(format!(
                "{} - {}",
                r.get::<_, String>(0)?,
                crate::paths::readable(&r.get::<_, String>(1)?)
            ))
        })?
        .collect::<Result<Vec<_>>>()?;
    let mut reason = evidence.join("\n");
    let status = if evidence.len() > 1 {
        "Confirmed"
    } else {
        reason.push_str("\nOnly one type of evidence supplies this ID.");
        "Inferred"
    };
    Ok(Some(Check {
        status,
        reason,
        inferred: None,
    }))
}

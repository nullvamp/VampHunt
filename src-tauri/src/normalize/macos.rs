use rusqlite::{Connection, Result};

// Keep raw names separate from inferred ones. Later parser jobs can supply
// the host, or reveal that a previously unique assignment was ambiguous.
pub(super) fn index(db: &Connection, source: &str) -> Result<()> {
    schema(db)?;
    db.execute("INSERT OR REPLACE INTO macos_index
        SELECT e.id,m.scope,m.kind,m.host,m.account,m.uid,m.uuid,m.hidden,m.group_name,m.member_uuid,
        m.terminal,m.event_code FROM source.macos_records m JOIN events e ON e.source_database=?1
        AND e.source_table='macos_records' AND e.source_sql_rowid=m.rowid",[source])?;
    identify(db, source, true)?;
    let accounts = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM source.macos_records WHERE kind='macos_account')",
        [],
        |r| r.get::<_, bool>(0),
    )?;
    if accounts {
        link_local_users(db)?
    }
    Ok(())
}

fn schema(db: &Connection) -> Result<()> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS macos_index(
        event_id INTEGER PRIMARY KEY, scope TEXT NOT NULL,kind TEXT NOT NULL,
        host TEXT,account TEXT,uid INTEGER,uuid TEXT,hidden INTEGER,group_name TEXT,member_uuid TEXT,
        terminal TEXT,code INTEGER);
        CREATE INDEX IF NOT EXISTS macos_by_kind ON macos_index(kind,event_id);
        CREATE INDEX IF NOT EXISTS macos_local_accounts ON macos_index(kind,scope,uid) WHERE kind='macos_account';
        CREATE INDEX IF NOT EXISTS macos_by_scope ON macos_index(scope,kind,uid);
        CREATE INDEX IF NOT EXISTS macos_by_uid ON macos_index(scope,uid,kind);
        CREATE INDEX IF NOT EXISTS macos_by_name ON macos_index(scope,account,kind);
        CREATE INDEX IF NOT EXISTS macos_by_uuid ON macos_index(scope,uuid,kind);
        CREATE INDEX IF NOT EXISTS macos_by_member ON macos_index(scope,member_uuid,kind);")?;
    Ok(())
}

fn identify(db: &Connection, source: &str, identity: bool) -> Result<()> {
    db.execute_batch(
        "CREATE TEMP TABLE mac_changed(id INTEGER PRIMARY KEY);
        CREATE TEMP TABLE mac_affected(entity TEXT,value TEXT,PRIMARY KEY(entity,value));",
    )?;
    db.execute(
        "INSERT INTO mac_changed SELECT id FROM events WHERE source_database=?1",
        [source],
    )?;
    if identity {
        db.execute_batch(
            "INSERT OR IGNORE INTO mac_changed
        SELECT m.event_id FROM macos_index m WHERE m.scope IN
        (SELECT scope FROM source.macos_records WHERE kind='macos_host') AND m.host IS NULL;
        INSERT OR IGNORE INTO mac_changed SELECT m.event_id
        FROM source.macos_records s JOIN macos_index m ON s.scope=m.scope AND s.uid=m.uid
        WHERE s.kind='macos_account' AND m.account IS NULL;
        INSERT OR IGNORE INTO mac_changed SELECT m.event_id
        FROM source.macos_records s JOIN macos_index m ON s.scope=m.scope AND s.uuid=m.member_uuid
        WHERE s.kind='macos_account' AND m.member_uuid IS NOT NULL;",
        )?;
    }
    db.execute_batch("
        INSERT OR IGNORE INTO mac_affected SELECT 'host',lower(host) FROM events WHERE id IN mac_changed AND host<>'';
        INSERT OR IGNORE INTO mac_affected SELECT 'user',lower(user) FROM events WHERE id IN mac_changed AND user<>'';")?;
    db.execute_batch(
        "UPDATE events AS e SET
        host=coalesce(m.host,(SELECT min(h.host) FROM macos_index h
            WHERE h.scope=m.scope AND h.kind='macos_host' HAVING count(DISTINCT h.host)=1)),
        user=coalesce(m.account,
            CASE WHEN m.member_uuid IS NOT NULL THEN (SELECT min(u.account) FROM macos_index u
              WHERE u.scope=m.scope AND u.kind='macos_account' AND u.uuid=m.member_uuid
              HAVING count(DISTINCT u.account)=1)
            WHEN m.uid IS NOT NULL THEN (SELECT min(u.account) FROM macos_index u
              WHERE u.scope=m.scope AND u.kind='macos_account' AND u.uid=m.uid
              HAVING count(DISTINCT u.account)=1) END)
        FROM macos_index m WHERE m.event_id IN mac_changed AND e.id=m.event_id;",
    )?;
    // Repair counts for earlier jobs without rebuilding the entire case.
    for field in ["user", "host"] {
        db.execute_batch(&format!("INSERT OR IGNORE INTO mac_affected SELECT '{field}',lower({field})
            FROM events WHERE id IN mac_changed AND {field}<>'';
            DELETE FROM entities WHERE entity_type='{field}' AND normalized_value IN
                (SELECT value FROM mac_affected WHERE entity='{field}');
            INSERT INTO entities(entity_type,value,normalized_value,first_seen,last_seen,event_count)
            SELECT '{field}',min({field}),lower({field}),min(timestamp_utc),max(timestamp_utc),count(*)
            FROM events WHERE lower({field}) IN (SELECT value FROM mac_affected WHERE entity='{field}')
            GROUP BY lower({field});"))?;
    }
    Ok(())
}

pub(super) fn relationships(db: &Connection) -> Result<()> {
    // The collection path is the stable endpoint, even when a Mac is renamed.
    db.execute_batch("INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
        WITH affected AS (SELECT DISTINCT scope,kind FROM source.macos_records
            WHERE kind NOT IN ('macos_group_member','macos_empty_session'))
        SELECT 'Mac collection',m.scope,
        CASE WHEN m.kind='macos_host' THEN 'host' WHEN m.kind='macos_version' THEN 'system'
            WHEN m.kind='macos_group' THEN 'group' WHEN m.account IS NOT NULL THEN 'account'
            WHEN m.uid IS NOT NULL THEN 'audit UID' ELSE 'record' END,
        coalesce(m.host,m.account,m.group_name,cast(m.uid AS TEXT),e.summary)||' @ '||m.scope,
        replace(substr(m.kind,7),'_',' '),min(e.timestamp_utc),max(e.timestamp_utc),count(*)
        FROM affected a JOIN macos_index m ON m.scope=a.scope AND m.kind=a.kind
        JOIN events e ON e.id=m.event_id GROUP BY 2,3,4,5;
        INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
        SELECT 'group',group_name||' @ '||scope,CASE WHEN account IS NULL THEN 'directory UUID' ELSE 'account' END,
        coalesce(account,member_uuid)||' @ '||scope,'lists member',count(*)
        FROM source.macos_records WHERE kind='macos_group_member' GROUP BY 2,3,4;
        INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
        SELECT 'directory UUID',uuid||' @ '||scope,'account',account||' @ '||scope,'identifies',count(*)
        FROM source.macos_records WHERE kind='macos_account' AND uuid IS NOT NULL GROUP BY 2,4;
        INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
        SELECT 'audit UID',uid||' @ '||scope,'account',account||' @ '||scope,'has local name',count(*)
        FROM source.macos_records WHERE kind='macos_account' GROUP BY 2,4;
        INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
        SELECT 'account',account||' @ '||scope,'terminal',terminal||' @ '||scope,'session recorded',min(time_utc),max(time_utc),count(*)
        FROM source.macos_records WHERE kind='macos_session' AND terminal IS NOT NULL AND account IS NOT NULL GROUP BY 2,4;
        DROP TABLE mac_changed; DROP TABLE mac_affected;")
}

pub(super) fn activity(db: &Connection, source: &str, parser: &str) -> Result<()> {
    schema(db)?;
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS mac_activity_coverage(
        source_database TEXT,parser TEXT,scope TEXT,source_path TEXT,records INTEGER,
        undated INTEGER,unresolved INTEGER,warnings INTEGER,details TEXT,
        PRIMARY KEY(source_database,source_path)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS mac_file_changes(
        event_id INTEGER PRIMARY KEY,scope TEXT,path TEXT,actions TEXT,flags TEXT,
        sequence TEXT,file_id TEXT,locator TEXT,source_path TEXT);",
    )?;
    db.execute("INSERT OR REPLACE INTO mac_activity_coverage SELECT ?1,?2,* FROM source.macos_activity_files",
        [source,parser])?;
    db.execute("INSERT OR REPLACE INTO macos_index(event_id,scope,kind,uid)
        SELECT e.id,a.scope,a.kind,a.uid FROM events e JOIN source.macos_activity a ON a.rowid=e.source_sql_rowid
        WHERE e.source_database=?1 AND e.source_table='macos_activity'",[source])?;
    // A daemon's effective UID is distinct from the connecting account.
    if parser == "macos-unified" {
        db.execute("UPDATE macos_index AS m SET account=e.user,uid=NULL
        FROM events e WHERE m.event_id=e.id AND e.source_database=?1 AND e.event_type GLOB 'macos_access_*'",[source])?;
    }
    if parser == "macos-fsevents" {
        // Keep only potential review locations in the rule index.
        db.execute("INSERT OR REPLACE INTO mac_file_changes
            SELECT e.id,a.scope,a.path,a.actions,a.flags,a.event_id,a.file_id,a.source_locator,a.source_path
            FROM events e JOIN source.macos_activity a ON a.rowid=e.source_sql_rowid
            WHERE e.source_database=?1 AND e.source_table='macos_activity'
            AND (a.path LIKE '%/.ssh/authorized_keys' OR a.path LIKE '%/private/etc/sudoers%'
              OR a.path LIKE '%/etc/sudoers%' OR ltrim(a.path,'/') LIKE 'private/etc/sudoers%' OR ltrim(a.path,'/') LIKE 'etc/sudoers%')",
            [source])?;
    }
    identify(db, source, false)?;
    if parser == "macos-unified" {
        link_local_users(db)?;
        if db.query_row("SELECT EXISTS(SELECT 1 FROM source.sqlite_master WHERE name='macos_launchd' AND type='table')",[],|r|r.get::<_,bool>(0))? {
            crate::mac_startup::index_launches(db,source)?;
        }
    }
    Ok(())
}

fn link_local_users(db: &Connection) -> Result<()> {
    db.execute_batch("INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
        SELECT 'local UID',u.uid||' @ '||u.scope,'account',u.account||' @ '||u.scope,'matches local user',count(*)
        FROM macos_index u WHERE u.kind='macos_account' AND (u.scope,u.uid) IN (
            SELECT DISTINCT a.scope,a.uid FROM mac_changed c JOIN macos_index a ON a.event_id=c.id WHERE a.uid IS NOT NULL)
        AND EXISTS(
            SELECT 1 FROM macos_index a WHERE a.scope=u.scope AND a.uid=u.uid AND a.kind GLOB 'macos_unified_*')
        GROUP BY 2,4;")
}

pub(super) fn activity_edges(db: &Connection, parser: &str) -> Result<()> {
    // Update the affected graph nodes, including earlier rotations. File paths
    // are source observations, never proof of who changed a file.
    if parser == "macos-fsevents" {
        db.execute_batch("INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
            SELECT 'Mac collection',scope,'journal',source_path,'filesystem records',records
            FROM source.macos_activity_files WHERE records>0;
            INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
            SELECT 'journal',source_path,'path',path||' @ '||scope,'recorded changes',count(*)
            FROM source.macos_activity WHERE path<>'' GROUP BY 2,4;")?;
    } else {
        db.execute_batch("INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
            SELECT 'Mac collection',scope,'log',source_path,'Unified Log',min(time_utc),max(time_utc),count(*)
            FROM source.macos_activity GROUP BY 2,4;
            INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
            SELECT 'log',source_path,'process',process||' @ '||scope,'messages from',min(time_utc),max(time_utc),count(*)
            FROM source.macos_activity WHERE process<>'' GROUP BY 2,4;
            INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
            SELECT 'process',process||' @ '||scope,'subsystem',subsystem||' @ '||scope,'logged to',
                min(time_utc),max(time_utc),count(*)
            FROM source.macos_activity WHERE process<>'' AND subsystem<>'' GROUP BY 2,4;
            INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
            SELECT 'local UID',uid||' @ '||scope,'process',process||' @ '||scope,'effective user in log',
                min(time_utc),max(time_utc),count(*)
            FROM source.macos_activity WHERE process<>'' AND uid IS NOT NULL GROUP BY 2,4;")?;
    }
    db.execute_batch("DROP TABLE mac_changed; DROP TABLE mac_affected;")
}

pub(super) fn startup(db: &Connection, source: &str) -> Result<()> {
    schema(db)?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS mac_startup_index(
        event_id INTEGER PRIMARY KEY,scope TEXT,kind TEXT,label TEXT,program TEXT,configuration TEXT,
        disabled INTEGER,allowed INTEGER,uid INTEGER,triggers TEXT,run_as TEXT,source_path TEXT,locator TEXT,
        developer TEXT,team_id TEXT,identifier TEXT);
        CREATE INDEX IF NOT EXISTS mac_job ON mac_startup_index(scope,label,kind,uid);
        CREATE INDEX IF NOT EXISTS mac_config ON mac_startup_index(scope,configuration,program);
        CREATE TABLE IF NOT EXISTS mac_startup_issues(
        source_database TEXT,source_path TEXT,issue TEXT,PRIMARY KEY(source_database,source_path));")?;
    db.execute("INSERT OR REPLACE INTO mac_startup_issues SELECT ?1,source_path,issue FROM source.startup_files WHERE issue IS NOT NULL",[source])?;
    db.execute("INSERT OR REPLACE INTO macos_index(event_id,scope,kind,account,uid,member_uuid)
        SELECT e.id,s.scope,s.kind,s.account,s.uid,s.member_uuid FROM source.macos_startup s JOIN events e
        ON e.source_database=?1 AND e.source_table='macos_startup' AND e.source_sql_rowid=s.rowid",[source])?;
    db.execute("INSERT OR REPLACE INTO mac_startup_index SELECT e.id,s.scope,s.kind,s.label,s.program,s.configuration,
        s.disabled,s.allowed,s.uid,s.triggers,s.run_as,s.source_path,s.source_locator,s.developer,s.team_id,s.identifier
        FROM source.macos_startup s JOIN events e ON e.source_database=?1 AND e.source_table='macos_startup'
        AND e.source_sql_rowid=s.rowid",[source])?;
    identify(db, source, false)
}
pub(super) fn startup_edges(db: &Connection) -> Result<()> {
    db.execute_batch("INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
        SELECT 'Mac collection',scope,'startup record',source_path||' : '||source_locator,replace(substr(kind,7),'_',' '),count(*)
        FROM source.macos_startup GROUP BY 2,4,5;
        INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
        SELECT 'startup record',source_path||' : '||source_locator,'path',program||' @ '||scope,'configured target',count(*)
        FROM source.macos_startup WHERE program IS NOT NULL GROUP BY 2,4;
        INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
        SELECT 'startup record',source_path||' : '||source_locator,'configuration',configuration||' @ '||scope,'references plist',count(*)
        FROM source.macos_startup WHERE configuration IS NOT NULL GROUP BY 2,4;
        DROP TABLE mac_changed; DROP TABLE mac_affected;")
}

// Most rows in a browser profile are visits. Keep only records needed for
// cross-source review here, leaving the full history in its parser database.
pub(super) fn web(db: &Connection, source: &str, primary: bool, context: bool) -> Result<()> {
    schema(db)?;
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS mac_web_index(
    event_id INTEGER PRIMARY KEY,scope TEXT,account TEXT,kind TEXT,started TEXT,ended TEXT,
    browser TEXT,profile TEXT,agent TEXT,bundle TEXT,device TEXT,target TEXT,url TEXT,chain TEXT,
    state INTEGER,opened INTEGER,locator TEXT,source_path TEXT);
    CREATE TABLE IF NOT EXISTS mac_web_urls(
    event_id INTEGER,scope TEXT,account TEXT,kind TEXT,url TEXT,stamp REAL,
    PRIMARY KEY(event_id,url,stamp)) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS mac_web_candidates ON mac_web_urls(scope,account,kind,url,stamp);
    CREATE INDEX IF NOT EXISTS mac_web_target ON mac_web_index(scope,account,target,kind);
    CREATE INDEX IF NOT EXISTS mac_web_kind ON mac_web_index(kind,event_id);",
    )?;
    if context {
        db.execute("INSERT OR REPLACE INTO macos_index(event_id,scope,kind,account)
            SELECT e.id,c.scope,e.event_type,c.account FROM events e CROSS JOIN source.browser_capture c
            WHERE e.source_database=?1 AND e.source_table='browser_context'",[source])?;
    }
    if !primary {
        return identify(db, source, false);
    }
    db.execute(
        "INSERT OR REPLACE INTO macos_index(event_id,scope,kind,account)
    SELECT e.id,w.scope,w.kind,w.account FROM source.macos_web w JOIN events e
    ON e.source_database=?1 AND e.source_table='macos_web' AND e.source_sql_rowid=w.rowid",
        [source],
    )?;
    db.execute("INSERT OR REPLACE INTO mac_web_index
    SELECT e.id,w.scope,w.account,w.kind,w.time_utc,w.end_utc,w.browser,w.profile,w.agent,w.bundle_id,w.device_id,w.target_path,
    w.url,w.url_chain,w.state,w.opened,w.source_locator,w.source_path
    FROM source.macos_web w JOIN events e ON e.source_database=?1 AND e.source_table='macos_web' AND e.source_sql_rowid=w.rowid
    WHERE w.kind IN ('macos_web_download','macos_web_quarantine','macos_web_app_usage','macos_web_app_focus')",[source])?;
    db.execute("INSERT OR IGNORE INTO mac_web_urls
    SELECT w.event_id,w.scope,w.account,w.kind,u.value,julianday(replace(t.value,' UTC',''))
    FROM events e JOIN mac_web_index w ON w.event_id=e.id
    JOIN json_each(coalesce(w.chain,json_array(w.url))) u
    JOIN json_each(json_array(w.started,w.ended)) t
    WHERE e.source_database=?1 AND w.account<>'' AND u.type='text' AND length(u.value)>0 AND t.value IS NOT NULL
    AND w.kind IN ('macos_web_download','macos_web_quarantine')",[source])?;
    identify(db, source, false)
}

pub(super) fn web_edges(db: &Connection, primary: bool) -> Result<()> {
    if !primary {
        return db.execute_batch("DROP TABLE mac_changed; DROP TABLE mac_affected;");
    }
    db.execute_batch("INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
    SELECT 'Mac collection',scope,'activity source',source_path,replace(substr(kind,11),'_',' '),count(*)
    FROM source.macos_web GROUP BY 2,4,5;
    INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
    SELECT 'activity source',source_path,'path',target_path||' @ '||scope,'download destination',count(*)
    FROM source.macos_web WHERE target_path IS NOT NULL GROUP BY 2,4;
    INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
    SELECT 'activity source',source_path,'application',bundle_id||' @ '||scope,replace(substr(kind,11),'_',' '),count(*)
    FROM source.macos_web WHERE bundle_id<>'' GROUP BY 2,4,5;
    DROP TABLE mac_changed; DROP TABLE mac_affected;")
}

pub(super) fn apps(db: &Connection, source: &str, security: bool) -> Result<()> {
    schema(db)?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS mac_apps(
 event_id INTEGER PRIMARY KEY,scope TEXT NOT NULL,kind TEXT,account TEXT,package TEXT,bundle TEXT,path TEXT,stamp TEXT,
 state TEXT,service TEXT,target TEXT,version TEXT,team TEXT,cdhash TEXT,session TEXT,locator TEXT,filename TEXT,code INTEGER);
 CREATE INDEX IF NOT EXISTS app_bundle ON mac_apps(scope,bundle,kind);
 CREATE INDEX IF NOT EXISTS app_path ON mac_apps(scope,path,kind);
 CREATE INDEX IF NOT EXISTS app_main ON mac_apps(scope,target,kind);
 CREATE INDEX IF NOT EXISTS app_package ON mac_apps(scope,package,kind);
 CREATE INDEX IF NOT EXISTS app_kind ON mac_apps(kind,event_id);
 CREATE INDEX IF NOT EXISTS app_session ON mac_apps(session,event_id) WHERE session IS NOT NULL;
 CREATE TABLE IF NOT EXISTS mac_app_packages(event_id INTEGER,scope TEXT,package TEXT,PRIMARY KEY(event_id,package)) WITHOUT ROWID;
 CREATE INDEX IF NOT EXISTS app_history ON mac_app_packages(scope,package);
 CREATE TABLE IF NOT EXISTS mac_app_issues(source TEXT,path TEXT,issue TEXT,UNIQUE(source,path,issue));")?;
    if security {
        db.execute("INSERT OR REPLACE INTO mac_apps(event_id,scope,kind,path,stamp,state,locator,filename,code)
    SELECT e.id,a.scope,l.security_type,l.security_path,a.time_utc,l.security_status,a.source_locator,a.source_path,l.security_code
    FROM source.macos_security_log l JOIN source.macos_activity a ON a.rowid=l.activity_row
    JOIN events e ON e.source_database=?1 AND e.source_sql_rowid=l.activity_row AND e.source_table='macos_activity'",[source])?;
        return Ok(());
    }
    db.execute(
        "INSERT OR IGNORE INTO mac_app_issues SELECT ?1,source_path,issue FROM source.app_issues",
        [source],
    )?;
    db.execute("INSERT OR REPLACE INTO macos_index(event_id,scope,kind,account)
   SELECT e.id,a.scope,a.kind,a.account FROM source.macos_apps a JOIN events e ON e.source_database=?1
   AND e.source_table='macos_apps' AND e.source_sql_rowid=a.rowid",[source])?;
    db.execute("INSERT OR REPLACE INTO mac_apps
    SELECT e.id,a.scope,a.kind,a.account,a.package_id,a.bundle_id,a.file_path,a.time_utc,a.status,a.service,a.target,
    a.version,a.team_id,a.code_hash,a.transaction_id,a.source_locator,a.source_path,a.status_code
    FROM source.macos_apps a JOIN events e ON e.source_database=?1 AND e.source_table='macos_apps' AND e.source_sql_rowid=a.rowid",[source])?;
    db.execute("INSERT OR IGNORE INTO mac_app_packages
    SELECT e.id,a.scope,p.value FROM source.macos_apps a JOIN events e ON e.source_database=?1 AND e.source_sql_rowid=a.rowid
    CROSS JOIN json_each(a.package_ids) p WHERE a.kind='macos_app_install' AND p.type='text' AND p.value<>''",[source])?;
    identify(db, source, false)?;
    // Aggregate membership by package. Full file lists remain in Event explorer.
    db.execute_batch("INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count,first_seen,last_seen)
 SELECT 'Mac collection',scope,CASE WHEN package_id IS NOT NULL THEN 'package' WHEN bundle_id IS NOT NULL THEN 'application' ELSE 'application evidence' END,
 coalesce(package_id,bundle_id,CASE WHEN kind<>'macos_app_member' THEN file_path END,source_path)||' @ '||scope,
 replace(substr(kind,11),'_',' '),count(*),min(time_utc),max(time_utc)
 FROM source.macos_apps GROUP BY 2,3,4,5;
 INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
 SELECT 'application',bundle_id||' @ '||scope,'path',target||' @ '||scope,'declared executable',count(*)
 FROM source.macos_apps WHERE kind='macos_app_bundle' AND target IS NOT NULL GROUP BY 2,4;
 INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count,first_seen,last_seen)
 SELECT CASE WHEN bundle_id IS NULL THEN 'path' ELSE 'application' END,coalesce(bundle_id,file_path)||' @ '||scope,
 'privacy service',service||' @ '||coalesce(account,'system or unknown')||' @ '||scope,status,count(*),min(time_utc),max(time_utc)
 FROM source.macos_apps WHERE kind='macos_app_permission' AND service<>'' AND coalesce(bundle_id,file_path)<>'' GROUP BY 1,2,4,5;")
}

pub(super) fn access(db: &Connection, source: &str, unified: bool) -> Result<()> {
    schema(db)?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS mac_access(
        event_id INTEGER PRIMARY KEY,scope TEXT,kind TEXT,account TEXT,target TEXT,peer TEXT,port INTEGER,
        method TEXT,fingerprint TEXT,program TEXT,setting TEXT,session TEXT,shell TEXT,stamp TEXT,filename TEXT,locator TEXT);
        CREATE INDEX IF NOT EXISTS mac_access_type ON mac_access(kind,event_id);
        CREATE INDEX IF NOT EXISTS mac_access_peer ON mac_access(scope,account,peer,kind,stamp);
        CREATE INDEX IF NOT EXISTS mac_access_key ON mac_access(scope,account,fingerprint,kind);
        CREATE INDEX IF NOT EXISTS mac_access_program ON mac_access(scope,account,program,kind,stamp);
        CREATE INDEX IF NOT EXISTS mac_access_session ON mac_access(scope,account,session,shell,kind);")?;
    let join = if unified { "a.activity_row" } else { "a.rowid" };
    db.execute(&format!("INSERT OR REPLACE INTO mac_access SELECT e.id,a.scope,a.kind,a.account,a.target_user,a.peer,a.port,
        a.method,a.fingerprint,a.program,a.setting,a.session,a.shell,a.time_utc,a.source_path,a.source_locator
        FROM source.macos_access a JOIN events e ON e.source_database=?1 AND e.source_sql_rowid={join}"),[source])?;
    if !unified {
        db.execute("INSERT OR REPLACE INTO macos_index(event_id,scope,kind,account)
            SELECT e.id,a.scope,a.kind,a.account FROM source.macos_access a JOIN events e ON e.source_database=?1 AND e.source_sql_rowid=a.rowid",[source])?;
        identify(db, source, false)?;
    }
    // Keep the source file in the graph so overlapping history snapshots
    // stay separate. Only a log observation can represent a login.
    db.execute_batch("INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
        SELECT 'Mac collection',scope,'access record',source_path,replace(substr(kind,14),'_',' '),min(time_utc),max(time_utc),count(*)
        FROM source.macos_access GROUP BY 2,4,5;
        INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
        SELECT 'account',account||' @ '||scope,'access record',source_path,'recorded in',min(time_utc),max(time_utc),count(*)
        FROM source.macos_access WHERE account<>'' GROUP BY 2,4;
        INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
        SELECT 'access record',source_path,CASE WHEN peer IS NOT NULL THEN 'remote host' WHEN fingerprint IS NOT NULL THEN 'public key' ELSE 'program' END,
        coalesce(peer,fingerprint,program)||' @ '||scope,replace(substr(kind,14),'_',' '),min(time_utc),max(time_utc),count(*)
        FROM source.macos_access WHERE coalesce(peer,fingerprint,program)<>'' AND kind<>'macos_access_grant' AND peer IS NOT 'Hashed host' GROUP BY 2,3,4,5;")
}

pub(super) fn network(db: &Connection, source: &str, activity: bool) -> Result<()> {
    schema(db)?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS mac_network(
        event_id INTEGER PRIMARY KEY,scope TEXT,kind TEXT,stamp TEXT,filename TEXT,locator TEXT,
        ssid TEXT,ssid_hex TEXT,security TEXT,interface TEXT,hardware TEXT,ip TEXT,router TEXT,
        program TEXT,since_utc TEXT,bytes_in INTEGER,bytes_out INTEGER,transport TEXT,
        label TEXT,disk TEXT,mount_path TEXT,volume_uuid TEXT,serial TEXT,vendor TEXT,product TEXT,boot TEXT);
        CREATE INDEX IF NOT EXISTS mac_network_type ON mac_network(kind,stamp,event_id);
        CREATE INDEX IF NOT EXISTS mac_wifi_time ON mac_network(scope,ssid_hex,kind,stamp);
        CREATE INDEX IF NOT EXISTS mac_interface ON mac_network(scope,interface,kind);
        CREATE INDEX IF NOT EXISTS mac_volume ON mac_network(scope,volume_uuid,kind);
        CREATE INDEX IF NOT EXISTS mac_disk_time ON mac_network(scope,boot,disk,stamp);")?;
    let join = if activity {
        "a.activity_row"
    } else {
        "a.rowid"
    };
    db.execute(&format!("INSERT OR REPLACE INTO mac_network
        SELECT e.id,a.scope,a.kind,a.time_utc,a.source_path,a.source_locator,a.ssid,a.ssid_hex,a.security,
        a.interface,a.hardware_address,a.ip,a.router,a.program,a.counters_since_utc,a.bytes_in,a.bytes_out,
        a.transport,a.label,a.disk,a.mount_path,a.volume_uuid,a.serial,a.vendor_id,a.product_id,a.boot_uuid
        FROM source.macos_network a JOIN events e ON e.source_database=?1 AND e.source_sql_rowid={join}"),[source])?;
    if !activity {
        db.execute("INSERT OR REPLACE INTO macos_index(event_id,scope,kind)
            SELECT e.id,a.scope,a.kind FROM source.macos_network a JOIN events e ON e.source_database=?1 AND e.source_sql_rowid=a.rowid",[source])?;
        identify(db, source, false)?;
    }
    // Scope graph nodes to their capture. Repeated network names and BSD disk
    // numbers across hosts are common. Preserve the source for each relationship.
    db.execute_batch("INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
        SELECT 'Mac collection',scope,'network or device record',source_path,replace(substr(kind,11),'_',' '),min(time_utc),max(time_utc),count(*)
        FROM source.macos_network GROUP BY 2,4,5;
        INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
        SELECT 'network or device record',source_path,
        CASE WHEN ssid IS NOT NULL THEN 'Wi-Fi network' WHEN program IS NOT NULL THEN 'process' WHEN mount_path IS NOT NULL THEN 'volume'
             WHEN disk IS NOT NULL THEN 'disk' WHEN transport='USB' THEN 'USB device' WHEN interface IS NOT NULL THEN 'interface' ELSE 'network' END,
        coalesce(ssid,program,mount_path,disk,label,serial,interface,ip)||CASE WHEN disk IS NOT NULL AND boot_uuid IS NOT NULL THEN ' (boot '||boot_uuid||')' ELSE '' END||' @ '||scope,
        replace(substr(kind,11),'_',' '),min(time_utc),max(time_utc),count(*)
        FROM source.macos_network WHERE coalesce(ssid,program,mount_path,disk,label,serial,interface,ip)<>'' GROUP BY 2,3,4,5;")
}

// Keep the original and captured paths separate. A Put Back destination is
// a Finder reference. A volume index path has no implied user identity.
pub(super) fn files(db: &Connection, source: &str) -> Result<()> {
    schema(db)?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS mac_files(
        event_id INTEGER PRIMARY KEY,scope TEXT,account TEXT,kind TEXT,stamp TEXT,
        filename TEXT,locator TEXT,target TEXT,original TEXT,app TEXT,basis TEXT,file_id TEXT,
        size INTEGER,note TEXT);
        CREATE INDEX IF NOT EXISTS mac_files_type ON mac_files(kind,stamp,event_id);
        CREATE INDEX IF NOT EXISTS mac_files_target ON mac_files(scope,target,kind,account);
        CREATE INDEX IF NOT EXISTS mac_files_origin ON mac_files(scope,original,kind,account) WHERE original IS NOT NULL;")?;
    db.execute("INSERT OR REPLACE INTO mac_files SELECT e.id,f.scope,f.account,f.kind,f.time_utc,
        f.source_path,f.source_locator,f.target_path,f.original_path,f.application,f.time_basis,f.file_id,f.size_bytes,f.note
        FROM source.macos_files f JOIN events e ON e.source_database=?1 AND e.source_sql_rowid=f.rowid",[source])?;
    db.execute("INSERT OR REPLACE INTO macos_index(event_id,scope,kind,account)
        SELECT e.id,f.scope,f.kind,f.account FROM source.macos_files f JOIN events e ON e.source_database=?1 AND e.source_sql_rowid=f.rowid",[source])?;
    identify(db, source, false)?;
    // Keep the graph small even when a Spotlight store indexes an entire volume.
    db.execute_batch("INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
        SELECT CASE WHEN account IS NULL THEN 'Mac collection' ELSE 'account' END,coalesce(account||' @ ','')||scope,
        'file activity source',source_path,replace(substr(kind,13),'_',' '),min(time_utc),max(time_utc),count(*)
        FROM source.macos_files GROUP BY 1,2,4,5;
        INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
        SELECT 'file activity source',source_path,'path',target_path||' @ '||scope,replace(substr(kind,13),'_',' '),min(time_utc),max(time_utc),count(*)
        FROM source.macos_files WHERE target_path<>'' AND kind NOT IN ('macos_files_index','macos_files_core','macos_files_putback')
        GROUP BY 2,4,5;
        INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
        SELECT 'path',target_path||' @ '||scope,'path',original_path||' @ '||scope,'Finder Put Back destination',count(*)
        FROM source.macos_files WHERE kind='macos_files_trash' AND note IS NULL AND target_path<>'' AND original_path<>'' GROUP BY 2,4;")
}

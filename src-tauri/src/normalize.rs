use rusqlite::{params, Connection};
use std::{path::Path, time::Duration};

pub(crate) mod browser;
mod macos;

fn schema(db: &Connection) -> Result<(), String> {
    db.execute_batch("PRAGMA journal_mode=WAL;
      CREATE TABLE IF NOT EXISTS events(
        id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp_utc TEXT, artifact_type TEXT NOT NULL,
        event_type TEXT NOT NULL, host TEXT, user TEXT, path TEXT, process TEXT, summary TEXT NOT NULL,
        parser TEXT NOT NULL, source_database TEXT NOT NULL, source_table TEXT NOT NULL,
        source_row_id TEXT NOT NULL, source_sql_rowid INTEGER, created_utc TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(source_database,source_table,source_row_id,event_type));
      CREATE INDEX IF NOT EXISTS idx_events_time ON events(timestamp_utc);
      CREATE INDEX IF NOT EXISTS idx_events_host ON events(host);
      CREATE INDEX IF NOT EXISTS idx_events_user ON events(user);
      CREATE INDEX IF NOT EXISTS idx_events_path ON events(path);
      CREATE INDEX IF NOT EXISTS idx_events_process ON events(process);
      CREATE INDEX IF NOT EXISTS idx_events_source_database ON events(source_database);
      CREATE INDEX IF NOT EXISTS idx_events_source_record ON events(source_database,source_table,source_sql_rowid);
      CREATE INDEX IF NOT EXISTS idx_events_host_normalized ON events(lower(host));
      CREATE INDEX IF NOT EXISTS idx_events_user_normalized ON events(lower(user));
      CREATE INDEX IF NOT EXISTS idx_events_path_normalized ON events(lower(path));
      CREATE INDEX IF NOT EXISTS idx_events_process_normalized ON events(lower(process));
      CREATE TABLE IF NOT EXISTS entities(
        id INTEGER PRIMARY KEY AUTOINCREMENT, entity_type TEXT NOT NULL, value TEXT NOT NULL,
        normalized_value TEXT NOT NULL, first_seen TEXT, last_seen TEXT, event_count INTEGER NOT NULL DEFAULT 0,
        UNIQUE(entity_type,normalized_value));
      CREATE TABLE IF NOT EXISTS relationships(
        id INTEGER PRIMARY KEY AUTOINCREMENT, source_type TEXT NOT NULL, source_value TEXT NOT NULL,
        target_type TEXT NOT NULL, target_value TEXT NOT NULL, relation TEXT NOT NULL,
        first_seen TEXT, last_seen TEXT, event_count INTEGER NOT NULL,
        UNIQUE(source_type,source_value,target_type,target_value,relation));") .map_err(|e| e.to_string())
}

fn refresh_entities(tx: &rusqlite::Transaction<'_>, source_database: &str) -> Result<(), String> {
    tx.execute_batch(
        "CREATE TEMP TABLE IF NOT EXISTS affected_entities(
           entity_type TEXT NOT NULL, normalized_value TEXT NOT NULL,
           PRIMARY KEY(entity_type,normalized_value)) WITHOUT ROWID;
         DELETE FROM affected_entities;",
    )
    .map_err(|error| error.to_string())?;
    let affected = tx.execute(
        "INSERT OR IGNORE INTO affected_entities
         SELECT 'host',lower(host) FROM events WHERE source_database=?1 AND host IS NOT NULL AND host<>''
         UNION ALL SELECT 'user',lower(user) FROM events WHERE source_database=?1 AND user IS NOT NULL AND user<>''
         UNION ALL SELECT 'path',lower(path) FROM events WHERE source_database=?1 AND path IS NOT NULL AND path<>''
         UNION ALL SELECT 'process',lower(process) FROM events WHERE source_database=?1 AND process IS NOT NULL AND process<>''",
        params![source_database],
    )
    .map_err(|error| error.to_string())?;
    if affected == 0 {
        return Ok(());
    }
    tx.execute(
        "DELETE FROM entities WHERE EXISTS(
           SELECT 1 FROM affected_entities affected
           WHERE affected.entity_type=entities.entity_type
             AND affected.normalized_value=entities.normalized_value)",
        [],
    )
    .map_err(|error| error.to_string())?;
    tx.execute_batch(
        "INSERT INTO entities(entity_type,value,normalized_value,first_seen,last_seen,event_count)
         SELECT values_used.kind,min(values_used.value),values_used.normalized_value,min(vh_utc(values_used.timestamp_utc)),max(vh_utc(values_used.timestamp_utc)),count(*)
         FROM (
           SELECT 'host' kind,host value,lower(host) normalized_value,timestamp_utc FROM events
             WHERE host IS NOT NULL AND host<>''
           UNION ALL SELECT 'user',user,lower(user),timestamp_utc FROM events WHERE user IS NOT NULL AND user<>''
           UNION ALL SELECT 'path',path,lower(path),timestamp_utc FROM events WHERE path IS NOT NULL AND path<>''
           UNION ALL SELECT 'process',process,lower(process),timestamp_utc FROM events WHERE process IS NOT NULL AND process<>''
         ) values_used
         JOIN affected_entities affected
           ON affected.entity_type=values_used.kind
          AND affected.normalized_value=values_used.normalized_value
         GROUP BY values_used.kind,values_used.normalized_value;",
    )
    .map_err(|error| error.to_string())
}

fn refresh_relationships(
    tx: &rusqlite::Transaction<'_>,
    source_database: &str,
) -> Result<(), String> {
    tx.execute_batch(
        "CREATE TEMP TABLE IF NOT EXISTS affected_relationships(
           source_type TEXT NOT NULL, source_normalized TEXT NOT NULL,
           target_type TEXT NOT NULL, target_normalized TEXT NOT NULL, relation TEXT NOT NULL,
           PRIMARY KEY(source_type,source_normalized,target_type,target_normalized,relation)) WITHOUT ROWID;
         DELETE FROM affected_relationships;",
    )
    .map_err(|error| error.to_string())?;
    let affected = tx.execute(
        "INSERT OR IGNORE INTO affected_relationships
         SELECT 'user',lower(user),'host',lower(host),'logged_on' FROM events
           WHERE source_database=?1 AND user IS NOT NULL AND user<>'' AND host IS NOT NULL AND host<>''
             AND event_type IN ('remote_logon','logon_success')
         UNION ALL
         SELECT 'process',lower(process),'path',lower(path),'referenced' FROM events
           WHERE source_database=?1 AND process IS NOT NULL AND process<>'' AND path IS NOT NULL AND path<>''",
        params![source_database],
    )
    .map_err(|error| error.to_string())?;
    // USN and MFT records often have no graph endpoints. In that case both
    // the delete and rebuild are empty, even on a multi-million-row case.
    if affected == 0 {
        return Ok(());
    }
    tx.execute(
        "DELETE FROM relationships WHERE EXISTS(
           SELECT 1 FROM affected_relationships affected
           WHERE affected.source_type=relationships.source_type
             AND affected.source_normalized=lower(relationships.source_value)
             AND affected.target_type=relationships.target_type
             AND affected.target_normalized=lower(relationships.target_value)
             AND affected.relation=relationships.relation)",
        [],
    )
    .map_err(|error| error.to_string())?;
    tx.execute_batch(
        "INSERT INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
         SELECT 'user',min(user),'host',min(host),'logged_on',min(vh_utc(timestamp_utc)),max(vh_utc(timestamp_utc)),count(*)
         FROM events JOIN affected_relationships affected
           ON affected.source_type='user' AND affected.source_normalized=lower(events.user)
          AND affected.target_type='host' AND affected.target_normalized=lower(events.host)
          AND affected.relation='logged_on'
         WHERE user IS NOT NULL AND user<>'' AND host IS NOT NULL AND host<>''
           AND event_type IN ('remote_logon','logon_success')
         GROUP BY lower(user),lower(host)
         UNION ALL
         SELECT 'process',min(process),'path',min(path),'referenced',min(vh_utc(timestamp_utc)),max(vh_utc(timestamp_utc)),count(*)
         FROM events JOIN affected_relationships affected
           ON affected.source_type='process' AND affected.source_normalized=lower(events.process)
          AND affected.target_type='path' AND affected.target_normalized=lower(events.path)
          AND affected.relation='referenced'
         WHERE process IS NOT NULL AND process<>'' AND path IS NOT NULL AND path<>''
         GROUP BY lower(process),lower(path);",
    )
    .map_err(|error| error.to_string())
}

fn statements(parser: &str) -> Option<&'static [&'static str]> {
    match parser {
        "linux-history" | "linux-unit" | "linux-cron"=>Some(&[
            "SELECT time_utc,CASE WHEN kind='saved_command' THEN 'linux_history'
                WHEN kind='cron_entry' THEN 'linux_cron' ELSE 'linux_unit' END,
                kind,NULL,account,source_path,NULL,
                CASE kind
                  WHEN 'saved_command' THEN shell||' history'||CASE WHEN complete=0 THEN ' (incomplete)' ELSE '' END
                  WHEN 'cron_entry' THEN 'Cron schedule · '||schedule
                  ELSE unit_name||CASE WHEN kind IN ('timer_override','service_override') THEN ' (drop-in)' ELSE '' END||
                     ' · '||directive||coalesce(' · '||schedule,'')||coalesce(' → '||target_unit,'')
                END||coalesce(' · '||program,'')||' · line '||line_start,
                'linux_activity',line_start,rowid FROM source.linux_activity"
        ]),
        "macos-files"=>Some(&[
            "SELECT time_utc,'macos_files',kind,NULL,account,coalesce(target_path,source_path),application,summary,
            'macos_files',rowid,rowid FROM source.macos_files"]),
        "macos-network"=>Some(&[
            "SELECT time_utc,'macos_network',kind,NULL,NULL,coalesce(mount_path,source_path),program,summary,
            'macos_network',rowid,rowid FROM source.macos_network"]),
        "macos-access"=>Some(&[
            "SELECT time_utc,'macos_access',kind,NULL,account,source_path,NULL,summary,
            'macos_access',rowid,rowid FROM source.macos_access"]),
        "macos-apps"=>Some(&[
            "SELECT time_utc,'macos_apps',kind,NULL,account,file_path,NULL,
            summary||coalesce(' - '||package_id,'')||coalesce(' - '||bundle_id,'')||coalesce(' - '||version,'')||
            coalesce(' - '||file_path,'')||CASE WHEN package_id IS NULL THEN coalesce(' - '||package_ids,'') ELSE '' END,
            'macos_apps',rowid,rowid FROM source.macos_apps"]),
        "macos-web"=>Some(&[
            "SELECT coalesce(time_utc,end_utc,annotation_utc),'macos_web',kind,NULL,account,target_path,NULL,summary||
             CASE WHEN kind='macos_web_quarantine' THEN coalesce(' - '||agent,'') ELSE '' END||
             coalesce(' - '||nullif(title,''),'')||coalesce(' - '||url,''),'macos_web',rowid,rowid FROM source.macos_web"]),
        "macos-startup"=>Some(&[
            "SELECT NULL,'macos_startup',kind,NULL,account,program,NULL,summary,'macos_startup',rowid,rowid FROM source.macos_startup"]),
        "macos-unified" | "macos-fsevents"=>Some(&[
            "SELECT time_utc,CASE WHEN kind='macos_fsevent' THEN 'macos_fsevents' ELSE 'macos_unified' END,
            kind,NULL,NULL,path,process,summary,'macos_activity',rowid,rowid FROM source.macos_activity"]),
        "macos-system" | "macos-accounts" | "macos-logins"=>Some(&[
            "SELECT time_utc,'macos_records',kind,host,account,coalesce(home,source_path),NULL,
             summary,'macos_records',rowid,rowid FROM source.macos_records"]),
        "linux-system"=>Some(&["SELECT NULL,'linux_system',kind,hostname,account,nullif(home,''),NULL,
            CASE kind
                WHEN 'local_account' THEN account||' · UID '||uid||' · GID '||gid||coalesce(' · '||nullif(shell,''),'')
                WHEN 'local_group' THEN group_name||' · GID '||gid||coalesce(' · '||(SELECT group_concat(value,', ') FROM json_each(members)),'')
                WHEN 'host_name' THEN 'Hostname · '||hostname
                WHEN 'os_release' THEN distribution||' · '||distribution_id||coalesce(' · '||version,'')
            END,'linux_system',line,rowid FROM source.linux_system"]),
        "linux-journal"=>Some(&["SELECT time_utc,'linux_journal',kind,host,account,
            coalesce(program,executable),process,
            CASE kind WHEN 'ssh_failed' THEN 'SSH failed' WHEN 'ssh_accepted' THEN 'SSH accepted'
                WHEN 'sudo_denied' THEN 'sudo denied' WHEN 'sudo_command' THEN 'sudo authorized'
                ELSE CASE priority WHEN 0 THEN 'Emergency' WHEN 1 THEN 'Alert' WHEN 2 THEN 'Critical'
                    WHEN 3 THEN 'Error' WHEN 4 THEN 'Warning' WHEN 5 THEN 'Notice'
                    WHEN 6 THEN 'Info' WHEN 7 THEN 'Debug' ELSE 'Journal' END END
            ||coalesce(' · '||account,'')||coalesce(' from '||remote_ip,'')||coalesce(' · '||method,'')
            ||coalesce(' as '||target_account,'')||coalesce(' · '||program,'')
            ||coalesce(' · '||unit,'')||coalesce(' · PID '||pid,'')||' · entry '||entry_no,
            'linux_journal',entry_no,rowid FROM source.linux_journal"]),
        "linux-sessions"=>Some(&["SELECT time_utc,'linux_sessions',kind,NULL,account,source_path,NULL,
            replace(kind,'_',' ')||coalesce(' · '||account,'')||coalesce(' · UID '||uid,'')
            ||coalesce(' from '||coalesce(remote_ip,remote_host),'')||coalesce(' · '||terminal,'')
            ||coalesce(' · PID '||pid,'')||coalesce(' · paired session '||duration_seconds||' s','')
            ||CASE WHEN byte_order='unresolved' THEN ' · time unresolved' ELSE '' END||' · byte '||source_offset,
            'linux_sessions',source_offset,rowid FROM source.linux_sessions"]),
        "linux-container"=>Some(&[
            "SELECT time_utc,'linux_containers',kind,NULL,run_as,source_path,NULL,
             CASE kind WHEN 'docker_host_config' THEN 'Host settings for ' ELSE 'Docker container ' END
             ||coalesce(name||' ','')||container_id||coalesce(' image '||image,'')
             ||CASE privileged WHEN 1 THEN ' (privileged)' ELSE '' END,
             'linux_containers',rowid,rowid FROM source.linux_containers",
            "SELECT NULL,'linux_mounts','docker_bind_mount',NULL,NULL,host_path,NULL,
             'Bind mount '||host_path||' to '||destination||CASE writable WHEN 1 THEN ' (writable)' WHEN 0 THEN ' (read only)' ELSE '' END
             ||' for '||coalesce(container_id,'unknown container'),'linux_mounts',rowid,rowid FROM source.linux_mounts"]),
        "linux-container-log"=>Some(&["SELECT time_utc,'linux_container_logs',kind,NULL,NULL,source_path,NULL,
             coalesce(namespace||'/'||pod||'/'||container||' ','')||coalesce(container_id||' ','')||stream
             ||CASE fragment WHEN 'P' THEN ' (partial)' ELSE '' END||' - '||substr(rtrim(message,char(13)||char(10)),1,320)
             ||CASE WHEN length(message)>320 THEN '...' ELSE '' END,
             'linux_container_logs',rowid,rowid FROM source.linux_container_logs"]),
        "linux-persistence"=>Some(&["SELECT NULL,'linux_persistence',kind,NULL,NULL,source_path,NULL,
             CASE kind WHEN 'module_config' THEN 'Configured module ' WHEN 'module_snapshot' THEN 'Module snapshot '||module_state||' '
             WHEN 'loader_preload' THEN 'Preload entry ' ELSE 'Desktop autostart ' END||coalesce(target,display_name,'entry')
             ||CASE WHEN hidden THEN ' (hidden)' WHEN gnome_enabled=0 THEN ' (disabled for GNOME)' ELSE '' END
             ||' at line '||line,'linux_persistence',rowid,rowid FROM source.linux_persistence"]),
        "linux-processes"=>Some(&[
            "SELECT NULL,'linux_processes','process_snapshot',NULL,NULL,executable,process,
            process||' · PID '||pid||coalesce(' · parent '||coalesce(parent_name||' ','')||'PID '||parent_pid,'')
            ||coalesce(' · UID '||uid,'')||coalesce(' · effective UID '||effective_uid,'')
            ||coalesce(' · '||executable,''),'linux_processes',pid,rowid FROM source.linux_processes",
            "SELECT NULL,'linux_sockets',kind,NULL,NULL,executable,process,
            process||' · PID '||pid||' · FD '||descriptor||' · inode '||inode||' · '||protocol||' '||state
            ||' · local '||coalesce(src_address,'address unresolved')||' port '||src_port
            ||CASE WHEN dst_port>0 THEN ' · peer '||coalesce(dst_address,'address unresolved')||' port '||dst_port ELSE '' END,
            'linux_sockets',rowid,rowid FROM source.linux_sockets"]),
        "linux-access"=>Some(&["SELECT NULL,'linux_access',kind,NULL,account,source_path,NULL,
            CASE kind WHEN 'authorized_key' THEN 'Authorized SSH key · '||key_type||' · '||fingerprint||coalesce(' · '||key_options,'')
            WHEN 'sudo_grant' THEN 'Sudo entry · '||host_scope||coalesce(' as '||run_as,'')||coalesce(' · '||password_tag,'')||' · '||program
            WHEN 'startup_source' THEN 'Shell startup includes '||program ELSE 'Shell startup references '||program END
            ||coalesce(' · '||account,'')||' · line '||line,'linux_access',rowid,rowid FROM source.linux_access"]),
        "linux-packages"=>Some(&["SELECT time_utc,'linux_packages','package_'||action,NULL,account,NULL,NULL,
            manager||' · '||action||' '||package||coalesce(':'||architecture,'')
            ||coalesce(' · from '||old_version,'')||coalesce(' · version '||new_version,'')
            ||' · '||state||CASE WHEN automatic THEN ' · automatic' ELSE '' END
            ||' · '||original_time||' · line '||line,
            'linux_packages',rowid,rowid FROM source.linux_packages"]),
        "linux-network"=>Some(&["SELECT time_utc,'linux_network',kind,host,NULL,NULL,NULL,
            replace(kind,'_',' ')||coalesce(' · '||protocol,'')||coalesce(' · '||name,'')
            ||CASE WHEN kind GLOB 'firewall_*' THEN ' · source ' WHEN protocol IS NOT NULL THEN ' · local ' ELSE ' · ' END
            ||coalesce(src_address,CASE WHEN src_port IS NOT NULL THEN 'address unresolved' ELSE '' END)||coalesce(' port '||src_port,'')
            ||CASE WHEN kind GLOB 'firewall_*' THEN ' · destination '||dst_address||coalesce(' port '||dst_port,'')
                WHEN dst_port>0 THEN ' · peer '||coalesce(dst_address,'address unresolved')||' port '||dst_port ELSE '' END
            ||coalesce(' · UID '||uid,'')||coalesce(' · inode '||inode,'')||coalesce(' · '||original_time,'')||' · line '||line,
            'linux_network',rowid,rowid FROM source.linux_network"]),
        "linux-files"=>Some(&["SELECT time_utc,'linux_files',kind,NULL,account,path,NULL,
            CASE kind WHEN 'file_trashed' THEN 'Trash entry' ELSE 'Recent file' END
            ||' · '||path||coalesce(' · '||application,'')||coalesce(' · '||mime_type,'')
            ||coalesce(' · '||original_time,'')||' · line '||line,
            'linux_files',rowid,rowid FROM source.linux_files"]),
        "linux-audit"=>Some(&["SELECT time_utc,'linux_audit',kind,host,account,
            CASE WHEN kind GLOB 'audit_path_*' THEN path ELSE coalesce(executable,path) END,process,
            'Audit '||serial||' · '||record_types||coalesce(' · '||result,'')
            ||coalesce(' · PID '||pid,'')||coalesce(' · UID '||uid,'')||coalesce(' · login UID '||auid,'')
            ||coalesce(' · '||remote_ip,'')||coalesce(' · '||path,'')||coalesce(' · '||audit_key,'')
            ||' · line '||line_start,
            'linux_audit',coalesce(json_extract(records,'$[0].file')||':','')||line_start,rowid FROM source.linux_audit"]),
        "linux-auth"=>Some(&["SELECT time_utc,'linux_auth',kind,host,account,
            CASE WHEN kind='sudo_command' THEN program END,process,
            CASE kind WHEN 'ssh_failed' THEN 'SSH failed' WHEN 'ssh_accepted' THEN 'SSH accepted'
                WHEN 'sudo_denied' THEN 'sudo denied' ELSE 'sudo authorized' END
            ||CASE WHEN invalid_user=1 THEN ' · invalid user ' ELSE ' · ' END||account
            ||coalesce(' from '||remote_ip,'')||coalesce(' · '||method,'')
            ||coalesce(' as '||target_account,'')||coalesce(' · '||program,'')
            ||CASE WHEN time_utc IS NULL THEN ' · local log time '||original_time ELSE '' END,
            'linux_auth',line,rowid FROM source.linux_auth"]),
        "windows-search"=>Some(&[
            "SELECT gathered_utc,'windows_search','indexed_item',computer,NULL,coalesce(path,url,file_name),NULL,
                'Windows Search indexed '||coalesce(path,url,file_name,title,'item '||work_id,'item')||coalesce(' · '||nullif(kind,''),''),
                'search_items',rowid,rowid FROM source.search_items",
            "SELECT NULL,'windows_search','gatherer_entry',NULL,NULL,coalesce(path,file_name),NULL,
                'Search gatherer entry without indexed properties · '||coalesce(path,file_name,document_id,'unknown'),
                'search_gathered',rowid,rowid FROM source.search_gathered WHERE indexed=0"
        ]),
        "pca"=>Some(&["SELECT time_utc,kind,CASE kind WHEN 'pca_launch' THEN 'program_execution' ELSE 'compatibility_record' END,
            NULL,NULL,program,NULL,CASE kind WHEN 'pca_launch' THEN 'PCA last launch · ' ELSE 'PCA compatibility record · ' END||program||
            coalesce(' · '||nullif(description,''),'')||coalesce(' · '||nullif(exit_code,''),''),
            'pca_records',line,rowid FROM source.pca_records"]),
        "wer"=>Some(&["SELECT time_utc,'windows_error','error_report',NULL,NULL,app_path,app_name,
            'Windows Error Reporting · '||coalesce(event_type,'Unknown')||coalesce(' · '||friendly_name,'')||coalesce(' · '||coalesce(app_path,app_name),''),
            'wer_reports',rowid,rowid FROM source.wer_reports"]),
        "timeline"=>Some(&["WITH activity AS (
                SELECT rowid AS rid,*,CASE
                    WHEN file_path GLOB '///[A-Za-z]:/*' OR file_path GLOB '/[A-Za-z]:/*'
                        THEN replace(ltrim(file_path,'/'),'/','\\')
                    WHEN file_path GLOB '[A-Za-z]:/*' OR file_path GLOB '//[a-zA-Z0-9]*/*'
                        THEN replace(file_path,'/','\\')
                    ELSE file_path END AS display_path FROM source.timeline_activity)
            SELECT start_utc,'windows_timeline',
            CASE WHEN source_table='ActivityOperation' THEN 'timeline_operation'
                WHEN status=3 THEN 'timeline_removed'
                WHEN activity_type=5 THEN 'timeline_open' WHEN activity_type=6 THEN 'app_usage'
                WHEN activity_type=10 THEN 'clipboard_history' WHEN activity_type=16 THEN 'clipboard_interaction'
                ELSE 'timeline_activity' END,NULL,NULL,
            CASE WHEN activity_type=5 AND source_table='Activity' AND status IS NOT 3 THEN display_path END,
            coalesce(app,app_name),
            CASE WHEN source_table='ActivityOperation' THEN 'Pending Timeline change · ' ELSE '' END||
            CASE status WHEN 3 THEN 'Removed entry · ' WHEN 4 THEN 'Ignored entry · ' ELSE '' END||
            CASE activity_type WHEN 5 THEN 'Timeline open' WHEN 6 THEN 'Application usage'
                WHEN 10 THEN 'Clipboard history' WHEN 16 THEN 'Clipboard interaction' ELSE 'Timeline activity' END||
            coalesce(' · '||coalesce(app_name,app),'')||
            CASE WHEN activity_type=5 THEN coalesce(' · '||coalesce(display_path,display_text,content_uri),'')
                 WHEN activity_type=6 THEN coalesce(' · '||duration_seconds||' seconds','') ELSE '' END,
            'timeline_activity',rid,rid FROM activity"]),
        "wmi"=>Some(&["SELECT NULL,'wmi','wmi_'||kind,NULL,NULL,NULL,NULL,
            namespace||' · '||class_name||coalesce(' · '||name,'')||coalesce(' · '||filter_ref||' → '||consumer_ref,'')||
            coalesce(' · '||substr(query,1,512),'')||coalesce(' · '||substr(action,1,512),''),
            'wmi_subscriptions',rowid,rowid FROM source.wmi_subscriptions"]),
        "ntfs-log"=>Some(&["SELECT NULL,'ntfs_log','ntfs_'||lower(record_type),NULL,NULL,NULL,NULL,
            'LSN '||lsn||' · '||coalesce(redo,record_type)||coalesce(' · undo '||undo,'')||
            coalesce(' · MFT '||mft_record,'')||coalesce(' · '||file_names,''),
            'ntfs_log_records',lsn,rowid FROM source.ntfs_log_records"]),
        "defender-history" => Some(&[
            "SELECT tracking_start_utc,'defender_history','defender_detection',NULL,NULL,resource,NULL,
                'Defender recorded '||threat_name||coalesce(' · '||resource_kind||' '||resource,'')||
                coalesce(' · SHA-256 '||reported_sha256,'')||' · '||detection_id,
                'defender_history',rowid,rowid FROM source.defender_history"
        ]),
        "browser-history" => Some(&[
            "SELECT visited_utc,'browser_history','browser_visit',NULL,profile,source_path,NULL,
                browser||' visit: '||coalesce(url,'[missing URL]')||coalesce(' — '||nullif(title,''),''),
                'browser_visits',visit_id,rowid FROM source.browser_visits",
            "SELECT CASE WHEN browser='Firefox' THEN ended_utc ELSE started_utc END,'browser_download','download_record',NULL,profile,nullif(target_path,''),NULL,
                browser||' download record: '||coalesce(target_path,'')||coalesce(' from '||final_url,'')||' (state '||coalesce(state,'unknown')||')',
                'browser_downloads',download_id,rowid FROM source.browser_downloads"
        ]),
        "powershell-history" => Some(&[
            "SELECT NULL,'powershell_history','saved_command',NULL,profile,source_path,NULL,
                CASE complete WHEN 0 THEN 'Incomplete history entry: ' ELSE 'PowerShell history: ' END||command,
                'powershell_history',line_start,rowid FROM source.powershell_history"
        ]),
        "scheduled-tasks" => Some(&[
            "SELECT registered_utc,'scheduled_task','task_definition',NULL,nullif(principal,''),nullif(trim(command,'\"'),''),nullif(executable,''),
                'Task '||coalesce(nullif(uri,''),source_path)||' — '||action_type||' '||coalesce(nullif(command,''),class_id,'')||coalesce(' '||nullif(arguments,''),''),
                'scheduled_tasks',source_path||':'||action_number,rowid FROM source.scheduled_tasks"
        ]),
        "evtx" => Some(&["SELECT EventTimestampUTC,'evtx','windows_event',Computer,UserID,NULL,NULL,coalesce(Provider,'Unknown')||' event '||coalesce(EventID,'?'),'evtx_events',SourceFile||':'||RecordID,rowid FROM source.evtx_events"]),
        "prefetch" => Some(&["SELECT last_executed,'prefetch','program_execution',NULL,NULL,filename,executable_name,coalesce(executable_name,filename)||' executed','prefetch_data',filename||':'||hash,rowid FROM source.prefetch_data"]),
        "mft" => Some(&["SELECT modified_time,'mft','file_modified',NULL,NULL,file_name,NULL,file_name||' modified','mft_records',volume_letter||':'||record_number,rowid FROM source.mft_records"]),
        "usn" => Some(&["SELECT timestamp,'usn','file_change',NULL,NULL,filename,NULL,coalesce(reason,'File change')||': '||filename,'journal_events',volume_letter||':'||usn,rowid FROM source.journal_events"]),
        "registry" => Some(&["SELECT NULL,'registry','registry_value',NULL,NULL,KeyPath,NULL,Hive||'\\'||KeyPath||'\\'||ValueName,'registry_values',Hive||':'||KeyPath||':'||ValueName,rowid FROM source.registry_values"]),
        "amcache" => Some(&["SELECT NULL,'amcache','application_inventory',NULL,NULL,KeyPath,NULL,InventoryType||': '||coalesce(ValueData,ValueName),'amcache_inventory',rowid,rowid FROM source.amcache_inventory"]),
        "shimcache" | "shimcache-hive" => Some(&["SELECT last_modified,'shimcache','application_observed',NULL,NULL,path,filename,filename||' observed in Shimcache','shimcache_entries',id,rowid FROM source.shimcache_entries"]),
        "srum"=>Some(&["WITH usage AS (
            SELECT rowid AS rid,TableName,RecordIndex,RecordJSON AS j,
              CASE upper(TableName) WHEN '{973F5D5C-1D90-4944-BE8E-24B94231A174}' THEN 'srum_network'
                WHEN '{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}' THEN 'srum_application'
                WHEN '{DD6636C4-8929-4683-974E-22C046A43763}' THEN 'srum_connectivity'
                ELSE 'resource_usage' END AS kind,
              nullif(json_extract(RecordJSON,'$.AppName'),'') AS app,
              nullif(json_extract(RecordJSON,'$.UserSid'),'') AS sid
            FROM source.srum_records)
            SELECT coalesce(replace(replace(CASE WHEN kind='srum_connectivity' THEN json_extract(j,'$.ConnectStartUTC') END,' UTC','Z'),' ','T'),
                replace(replace(json_extract(j,'$.TimeStampUTC'),' UTC','Z'),' ','T'),nullif(json_extract(j,'$.TimeStamp'),'NULL')),
                'srum',kind,NULL,sid,CASE WHEN instr(app,'\\')>0 THEN app END,
                CASE WHEN instr(app,'\\')=0 THEN app END,
            CASE kind WHEN 'srum_network' THEN 'SRUM network usage · '||coalesce(app,'Unresolved application')||
                ' · sent '||coalesce(nullif(json_extract(j,'$.BytesSent'),'NULL'),'?')||' bytes · received '||
                coalesce(nullif(json_extract(j,'$.BytesRecvd'),'NULL'),'?')||' bytes'
              WHEN 'srum_application' THEN 'SRUM application usage · '||coalesce(app,'Unresolved application')
              WHEN 'srum_connectivity' THEN 'SRUM network connectivity'||coalesce(' · interface '||json_extract(j,'$.InterfaceLuid'),'')||
                coalesce(' · '||nullif(json_extract(j,'$.ConnectedTime'),'NULL')||' seconds','')
              ELSE 'SRUM '||TableName||' record'||coalesce(' · '||app,'') END,
            'srum_records',TableName||':'||RecordIndex,rid FROM usage"]),
        "recycle-bin" => Some(&["SELECT deletion_time,'recycle_bin','file_deleted',NULL,user_sid,original_path,NULL,original_filename||' deleted','recycle_bin_entries',rowid,rowid FROM source.recycle_bin_entries"]),
        "lnk" => Some(&["SELECT Time_Access,'lnk',CASE WHEN Time_Access IS NULL THEN 'shortcut_record' ELSE 'shortcut_target_access' END,NULL,NULL,coalesce(Local_Path,Network_Share_Name),NULL,Source_Name||CASE WHEN Time_Access IS NULL THEN ' · shortcut' ELSE ' · target access time recorded in shortcut' END,'LNK_Files',Source_Path,rowid FROM source.LNK_Files"]),
        "jump-lists" => Some(&[
            "SELECT Time_Access,'jump_list','recent_item',NULL,NULL,coalesce(nullif(Local_Path,''),DestList_Path,Network_Share_Name),NULL,Source_Name||' recent item','Automatic_JumpLists',Source_Path||':'||entry_number,rowid FROM source.Automatic_JumpLists",
            "SELECT NULL,'jump_list','recent_item',NULL,NULL,coalesce(Local_Path,Network_Share_Name),NULL,Source_Name||' custom destination','Custom_JumpLists',entry_id,rowid FROM source.Custom_JumpLists"
        ]),
        _ => None,
    }
}

#[cfg(test)]
pub fn normalize(parser: &str, parser_db: &Path, case_db: &Path) -> Result<usize, String> {
    with_context(parser, parser_db, case_db, None, &[])
}

pub fn with_context(
    parser: &str,
    parser_db: &Path,
    case_db: &Path,
    context: Option<&crate::linux_context::Summary>,
    trash_inputs: &[crate::jobs::SourceManifestEntry],
) -> Result<usize, String> {
    let mut queries = statements(parser)
        .ok_or_else(|| format!("No normalizer is registered for {parser}"))?
        .to_vec();
    let mut db = Connection::open(case_db).map_err(|e| e.to_string())?;
    db.busy_timeout(Duration::from_secs(30))
        .map_err(|error| error.to_string())?;
    db.execute_batch(
        "PRAGMA synchronous=NORMAL; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-65536;",
    )
    .map_err(|error| error.to_string())?;
    schema(&db)?;
    crate::event_time::register(&db)?;
    let has_source_rowid = db
        .prepare("PRAGMA table_info(events)")
        .map_err(|e| e.to_string())?
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(|e| e.to_string())?
        .filter_map(Result::ok)
        .any(|name| name == "source_sql_rowid");
    if !has_source_rowid {
        db.execute("ALTER TABLE events ADD COLUMN source_sql_rowid INTEGER", [])
            .map_err(|e| e.to_string())?;
    }
    let source_database = crate::paths::display(parser_db);
    db.execute("ATTACH DATABASE ?1 AS source", params![source_database])
        .map_err(|e| e.to_string())?;
    // Older parser databases lack the supplemental tables.
    let has_table = |name: &str| {
        db.query_row(
            "SELECT EXISTS(SELECT 1 FROM source.sqlite_master WHERE type='table' AND name=?1)",
            [name],
            |r| r.get::<_, bool>(0),
        )
        .map_err(|e| e.to_string())
    };
    let network_log=matches!(parser,"macos-unified"|"macos-fsevents") && has_table("macos_network")?;
    let access_log = parser=="macos-unified" && has_table("macos_access")?;
    let security_log = parser=="macos-unified" && has_table("macos_security_log")?;
    if access_log && security_log {
        queries[0]="SELECT a.time_utc,'macos_unified',coalesce(x.kind,l.security_type,a.kind),NULL,x.account,
          coalesce(l.security_path,a.path),a.process,
          CASE WHEN x.kind IS NOT NULL THEN x.summary WHEN l.security_type IS NULL THEN a.summary ELSE
          CASE WHEN l.security_type='macos_app_scan' THEN 'Gatekeeper' ELSE 'XProtect Remediator' END ||' - '||l.security_status||
          coalesce(' - '||l.security_code,'')||coalesce(' - '||l.security_path,'') END,
          'macos_activity',a.rowid,a.rowid FROM source.macos_activity a
          LEFT JOIN source.macos_security_log l ON l.activity_row=a.rowid
          LEFT JOIN source.macos_access x ON x.activity_row=a.rowid";
    } else if security_log {
        queries[0]="SELECT a.time_utc,'macos_unified',coalesce(l.security_type,a.kind),NULL,NULL,coalesce(l.security_path,a.path),a.process,
          CASE WHEN l.security_type IS NULL THEN a.summary ELSE
          CASE WHEN l.security_type='macos_app_scan' THEN 'Gatekeeper' ELSE 'XProtect Remediator' END ||' - '||l.security_status||
          coalesce(' - '||l.security_code,'')||coalesce(' - '||l.security_path,'') END,
          'macos_activity',a.rowid,a.rowid FROM source.macos_activity a LEFT JOIN source.macos_security_log l ON l.activity_row=a.rowid";
    }
    let browser_job =
        matches!(parser, "macos-web" | "browser-history") && has_table("browser_capture")?;
    let browser_context = browser_job && has_table("browser_context")?;
    let primary_web = parser == "macos-web" && has_table("macos_web")?;
    if browser_context {
        if !primary_web && !has_table("browser_visits")? {
            queries.clear();
        }
        queries.push("SELECT w.time_utc,'browser_context',w.kind,NULL,c.account,NULL,NULL,
            w.confidence||' - '||replace(w.kind,'_',' ')||coalesce(' - '||w.domain,'')||
            coalesce(' - '||w.bundle_id,'')||CASE WHEN w.origin<>'Unresolved' THEN ' - '||w.origin ELSE '' END,
            'browser_context',w.rowid,w.rowid FROM source.browser_context w CROSS JOIN source.browser_capture c");
    }
    let mac_recovery = match parser {
        "macos-fsevents" | "macos-unified" => has_table("macos_clock_files")?,
        "macos-logins" => db
            .prepare("SELECT file_path FROM source.macos_records")
            .is_ok(),
        _ => false,
    };
    if (mac_recovery && parser == "macos-logins")
        || (parser == "macos-system"
            && db
                .prepare("SELECT file_path FROM source.macos_records")
                .is_ok())
    {
        queries[0]="SELECT time_utc,'macos_records',kind,host,account,coalesce(file_path,home,source_path),NULL,
            summary,'macos_records',rowid,rowid FROM source.macos_records";
    }
    let cgroups = parser == "linux-processes" && has_table("linux_cgroups")?;
    let journal_ids =
        matches!(parser, "linux-auth" | "linux-journal") && has_table("linux_journal_containers")?;
    let log_recovery = parser == "linux-container-log" && has_table("linux_log_recovery")?;
    let metadata_recovery = parser == "linux-container" && has_table("linux_container_recovery")?;
    if metadata_recovery {
        queries[0]="SELECT time_utc,'linux_containers',kind,NULL,run_as,source_path,NULL,
            CASE kind WHEN 'docker_host_config' THEN 'Host settings for ' ELSE 'Docker container ' END
            ||coalesce(name||' ','')||coalesce(container_id,'(unknown ID)')||coalesce(' image '||image,'')
            ||CASE privileged WHEN 1 THEN ' (privileged)' ELSE '' END||coalesce(' - '||incomplete,''),
            'linux_containers',rowid,rowid FROM source.linux_containers";
    }
    if log_recovery {
        queries[0]="SELECT time_utc,'linux_container_logs',kind,NULL,NULL,source_path,NULL,
            coalesce(namespace||'/'||pod||'/'||container||' ','')||coalesce(container_id||' ','')||stream
            ||CASE WHEN time_utc IS NULL THEN ' (time unknown)' ELSE '' END
            ||CASE WHEN assembled_message IS NOT NULL THEN ' (reassembled)' WHEN fragment='P' THEN ' (partial)' ELSE '' END
            ||' - '||substr(rtrim(coalesce(assembled_message,message),char(13)||char(10)),1,320)
            ||CASE WHEN length(coalesce(assembled_message,message))>320 THEN '...' ELSE '' END,
            'linux_container_logs',rowid,rowid FROM source.linux_container_logs";
    }
    if journal_ids && parser == "linux-auth" {
        queries.push("SELECT time_utc,'linux_journal_containers','container_journal',host,NULL,source_path,NULL,
            'Journal container '||container_id||coalesce(' '||container_name,'')||coalesce(' image '||image,'')||' line '||entry_no,
            'linux_journal_containers',entry_no,entry_no FROM source.linux_journal_containers");
    }
    if cgroups {
        queries.push(
            "SELECT NULL,'linux_cgroups','container_membership',NULL,NULL,source_path,process,
            process||' (PID '||pid||') in '||runtime||' group '||container_id,
            'linux_cgroups',rowid,rowid FROM source.linux_cgroups",
        );
    }
    let journal_details = parser == "linux-journal" && has_table("journal_recovery")?;
    let audit_details = parser == "linux-audit" && has_table("linux_audit_files")?;
    if parser == "amcache" && has_table("amcache_entries")? {
        queries[0]="SELECT key_written_utc,'amcache','application_inventory',NULL,NULL,coalesce(file_path,key_path),NULL,
            kind||' · '||coalesce(name,file_path,key_path)||coalesce(' · '||program_name,'')||coalesce(' · '||publisher,'')||
            coalesce(' · '||version,'')||coalesce(' · SHA-1 '||file_sha1,'')||
            CASE WHEN key_written_utc IS NULL THEN '' ELSE ' · inventory key updated' END,
            'amcache_entries',key_path,rowid FROM source.amcache_entries";
    }
    if parser=="prefetch" && db.prepare("SELECT run_times FROM source.prefetch_data LIMIT 0").is_ok() {
        // The most recent run keeps its original reference. Do not double count
        // the first slot, or equate the saved dates with the lifetime counter.
        queries.push("SELECT j.value,'prefetch','program_execution',NULL,NULL,p.filename,p.executable_name,
            coalesce(p.executable_name,p.filename)||' executed · earlier Prefetch run',
            'prefetch_data',p.filename||':'||p.hash||':run:'||j.key,p.rowid
            FROM source.prefetch_data p JOIN json_each(CASE WHEN json_valid(p.run_times) THEN p.run_times ELSE '[]' END) j
            WHERE j.type='text' AND j.value<>'' AND j.key>0");
    }
    if parser == "evtx" && has_table("evtx_activity")? {
        // Enrich in place. Rule links still use the original EVTX row ID.
        queries[0]="SELECT e.EventTimestampUTC,'evtx',coalesce(a.kind,'windows_event'),e.Computer,
            CASE WHEN a.kind IN ('remote_logon','remote_logon_failed','logon_success','logon_failed','process_created','clipboard_change','network_connection','explicit_credentials') THEN coalesce(a.account,e.UserID) ELSE e.UserID END,
            CASE WHEN json_valid(e.EventData) THEN CASE
                WHEN a.kind IN ('file_created','file_deleted') THEN json_extract(e.EventData,'$.TargetFilename')
                WHEN a.kind='image_loaded' THEN json_extract(e.EventData,'$.ImageLoaded')
                WHEN a.kind='script_block' THEN json_extract(e.EventData,'$.Path')
                WHEN a.kind IN ('process_created','clipboard_change','network_connection','dns_query') THEN coalesce(json_extract(e.EventData,'$.Image'),json_extract(e.EventData,'$.NewProcessName')) END END,
            CASE WHEN json_valid(e.EventData) AND a.kind IN ('network_connection','file_created','file_deleted','image_loaded','dns_query','registry_change') THEN json_extract(e.EventData,'$.Image') END,
            coalesce(a.summary||' · ','')||coalesce(e.Provider,'Unknown')||' event '||coalesce(e.EventID,'?'),
            'evtx_events',e.SourceFile||':'||e.RecordID,e.rowid FROM source.evtx_events e
            LEFT JOIN source.evtx_activity a ON a.source_file=e.SourceFile AND a.record_id=e.RecordID";
    }
    if parser == "browser-history" && has_table("browser_items")? {
        queries.push("SELECT added_utc,'browser_'||kind,'saved_'||kind,NULL,profile,source_path,NULL,
            browser||' '||kind||' · '||coalesce(label,'')||coalesce(' · '||url,''),'browser_items',rowid,rowid FROM source.browser_items");
    }
    if parser == "registry" && has_table("registry_networks")? {
        queries.push("SELECT NULL,'network_profile','network_configuration',NULL,NULL,key_path,NULL,
            coalesce(profile_name,'Network')||' · '||profile_guid||coalesce(' · Created '||created_local||' local','')||
            coalesce(' · Last connected '||last_connected_local||' local',''),
            'registry_networks',rowid,rowid FROM source.registry_networks");
        if has_table("registry_signatures")? {
            queries.push("SELECT NULL,'network_signature','network_signature',NULL,NULL,s.key_path,NULL,
                coalesce(n.profile_name,s.first_network,'Network')||' · '||s.management||coalesce(' · Gateway '||s.gateway_mac,'')||
                coalesce(' · DNS '||s.dns_suffix,'')||coalesce(' · '||s.profile_guid,''),
                'registry_signatures',s.rowid,s.rowid FROM source.registry_signatures s LEFT JOIN source.registry_networks n
                ON n.hive=s.hive AND n.profile_guid=s.profile_guid COLLATE NOCASE");
        }
    }
    if parser == "registry" && has_table("registry_activity")? {
        queries.push("SELECT observed_utc,artifact,'registry_activity',NULL,subject,program,nullif(filename,''),
            CASE artifact WHEN 'userassist' THEN 'UserAssist' ELSE upper(artifact) END||' reference: '||program,
            'registry_activity',rowid,rowid FROM source.registry_activity");
    }
    if parser == "registry" && has_table("registry_history")? {
        queries.push("SELECT NULL,artifact,'saved_reference',
            CASE WHEN artifact IN ('rdp_history','rdp_server') THEN target END,profile,
            CASE WHEN artifact NOT IN ('rdp_history','rdp_server','explorer_search') THEN target END,
            CASE WHEN artifact<>'compatibility_layer' THEN application END,
            CASE artifact WHEN 'recent_document' THEN 'Recent document'
                WHEN 'explorer_search' THEN 'File Explorer search'
                WHEN 'compatibility_store' THEN 'Compatibility Assistant entry'
                WHEN 'compatibility_layer' THEN 'Compatibility settings'
                WHEN 'shellbag' THEN 'ShellBag' WHEN 'rdp_history' THEN 'RDP client history'
                WHEN 'rdp_server' THEN 'Saved RDP server'
                WHEN 'last_visited' THEN 'Last visited folder' WHEN 'last_visited_legacy' THEN 'Last visited folder'
                ELSE 'Open/Save dialog' END || coalesce(' #'||mru_rank,'')||' · '||target||
                coalesce(' · '||application,'')||coalesce(' · Username hint '||username_hint,'')||
                CASE WHEN decode_status='partial' THEN ' (partial path)' ELSE '' END,
            'registry_history',rowid,rowid FROM source.registry_history");
    }
    if parser == "registry" && has_table("registry_services")? {
        queries.push("SELECT NULL,'windows_service','service_configuration',NULL,NULL,binary_path,filename,
            'Service '||service_name||coalesce(' · '||display_name,'')||coalesce(' · '||start_mode,'')||
            coalesce(' · '||account,'')||coalesce(' · '||image_path,'')||coalesce(' · DLL '||service_dll,'')||
            CASE current_set WHEN 0 THEN ' (alternate control set)' ELSE '' END,
            'registry_services',rowid,rowid FROM source.registry_services");
    }
    if parser == "registry" && has_table("registry_usb")? {
        queries.push("SELECT observed_utc,'usb_device','usb_'||property,NULL,NULL,key_path,NULL,
            bus||' '||replace(property,'_',' ')||' · '||coalesce(device_name,device_id)||' · '||instance_id||
            coalesce(' · '||manufacturer,'')||coalesce(' · '||container_id,'')||
            CASE current_set WHEN 0 THEN ' (alternate control set)' ELSE '' END,
            'registry_usb',rowid,rowid FROM source.registry_usb");
    }
    let mft_snapshot = parser == "mft" && has_table("mft_source")?;
    let journal = parser == "usn" && has_table("journal_paths")?;
    if mft_snapshot {
        queries[0]="SELECT modified_time,'mft',CASE WHEN modified_time IS NULL THEN 'mft_record' ELSE 'file_modified' END,
            NULL,NULL,coalesce(reconstructed_path,nullif(file_name,'')),NULL,
            coalesce(nullif(file_name,''),'MFT record '||record_number)||
            CASE WHEN in_use=0 THEN ' · unallocated' ELSE '' END||
            CASE WHEN reconstructed_path IS NULL THEN ' · '||path_status ELSE '' END,
            'mft_records',volume_letter||':'||record_number,rowid FROM source.mft_records";
        queries.push("SELECT NULL,'mft','alternate_name',NULL,NULL,coalesce(reconstructed_path,file_name),NULL,
            file_name||' · additional name for MFT record '||record_number,'mft_file_names',rowid,rowid
            FROM source.mft_file_names WHERE is_primary=0");
        queries.push(if has_table("mft_zone_identifiers")? {
            "SELECT NULL,'mft','named_stream',NULL,NULL,
            coalesce(r.reconstructed_path,nullif(d.file_name,''))||':'||d.attribute_name,NULL,
            d.attribute_name||' · '||d.size||' bytes · MFT record '||d.record_number||
            coalesce(' · ZoneId='||z.zone_id,'')||coalesce(' · '||z.host_url,'')||coalesce(' · '||z.referrer_url,''),
            'mft_data_attributes',d.rowid,d.rowid FROM source.mft_data_attributes d
            JOIN source.mft_records r USING(record_number,volume_letter)
            LEFT JOIN source.mft_zone_identifiers z ON z.stream_rowid=d.rowid WHERE d.attribute_name<>''"
        } else {
            "SELECT NULL,'mft','named_stream',NULL,NULL,
            coalesce(r.reconstructed_path,nullif(d.file_name,''))||':'||d.attribute_name,NULL,
            d.attribute_name||' · '||d.size||' bytes · MFT record '||d.record_number,'mft_data_attributes',d.rowid,d.rowid
            FROM source.mft_data_attributes d JOIN source.mft_records r USING(record_number,volume_letter) WHERE d.attribute_name<>''"
        });
    }
    if journal {
        queries[0]="SELECT j.timestamp,'usn','file_change',NULL,NULL,coalesce(p.reconstructed_path,j.filename),NULL,
            coalesce(j.reason,'File change')||': '||j.filename||coalesce(' · '||p.path_status,''),
            'journal_events',j.volume_letter||':'||j.usn,j.rowid FROM source.journal_events j LEFT JOIN source.journal_paths p USING(volume_letter,usn)";
    }
    if parser == "usn" && has_table("journal_extents")? {
        queries.push(
            "SELECT NULL,'usn','changed_extent',NULL,NULL,NULL,NULL,
            'USN v4 '||frn||' '||reason||' at byte '||file_offset||' ('||byte_length||' bytes)',
            'journal_extents',stream_offset||':'||extent_number,rowid FROM source.journal_extents",
        );
    }
    let network = parser == "registry"
        && has_table("registry_networks")?
        && has_table("registry_signatures")?;
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
    crate::event_time::index(&tx)?;
    let mut inserted = 0;
    let source_host = context
        .filter(|s| {
            !s.mixed_hosts
                && matches!(
                    parser,
                    "linux-sessions"
                        | "linux-access"
                        | "linux-processes"
                        | "linux-container"
                        | "linux-container-log"
                        | "linux-persistence"
                )
        })
        .and_then(|s| s.host.as_deref());
    for query in queries {
        let projection=if network_log && parser=="macos-unified" {
            "SELECT n.timestamp_utc,n.artifact_type,coalesce(x.kind,n.event_type),coalesce(n.host,?3),n.user,n.path,n.process,
             coalesce(x.summary,n.summary),?1,?2,n.source_table,CAST(n.source_row_id AS TEXT),n.source_sql_rowid
             FROM normalized n LEFT JOIN source.macos_network x ON x.activity_row=n.source_sql_rowid"
        }else{
            "SELECT timestamp_utc,artifact_type,event_type,coalesce(host,?3),user,path,process,summary,?1,?2,source_table,CAST(source_row_id AS TEXT),source_sql_rowid FROM normalized"
        };
        let sql = format!("WITH normalized(timestamp_utc,artifact_type,event_type,host,user,path,process,summary,source_table,source_row_id,source_sql_rowid) AS ({query}) INSERT OR IGNORE INTO events(timestamp_utc,artifact_type,event_type,host,user,path,process,summary,parser,source_database,source_table,source_row_id,source_sql_rowid,utc_ticks) SELECT *,vh_ticks(timestamp_utc) FROM ({projection})");
        inserted += tx
            .execute(&sql, params![parser, source_database, source_host])
            .map_err(|e| format!("Could not normalize {parser}: {e}"))?;
    }
    if parser=="evtx" && tx.prepare("SELECT EventData FROM source.evtx_events LIMIT 0").is_ok(){
        crate::event_search::index(&tx,&source_database)?;
    }
    if let Some(context) = context {
        tx.execute_batch("CREATE TABLE IF NOT EXISTS linux_context(
            source_database TEXT PRIMARY KEY, digest TEXT NOT NULL, summary TEXT NOT NULL, corrected INTEGER NOT NULL DEFAULT 0
        );").map_err(|e|e.to_string())?;
        let table = match parser {
            "linux-auth" => "linux_auth",
            "linux-network" => "linux_network",
            "linux-files" => "linux_files",
            "linux-packages" => "linux_packages",
            _ => "",
        };
        let corrected = if table.is_empty() {
            0
        } else {
            tx.execute(&format!("UPDATE events AS e SET summary=e.summary||' · '||s.time_basis
            FROM source.{table} AS s WHERE e.source_database=?1 AND s.rowid=e.source_sql_rowid AND s.time_basis IS NOT NULL
            AND instr(e.summary,s.time_basis)=0 AND s.time_utc IS NOT NULL"),[&source_database]).map_err(|e|e.to_string())?
        };
        tx.execute(
            "INSERT OR IGNORE INTO linux_context VALUES(?1,?2,?3,?4)",
            params![
                source_database,
                context.digest,
                serde_json::to_string(context).map_err(|e| e.to_string())?,
                corrected
            ],
        )
        .map_err(|e| e.to_string())?;
    }
    if journal_details {
        tx.execute_batch("CREATE TABLE IF NOT EXISTS journal_recovery(
            source_database TEXT PRIMARY KEY,source_path TEXT,expected TEXT,recovered INTEGER,reason TEXT);")
            .map_err(|e|e.to_string())?;
        let damaged = tx
            .execute(
                "INSERT OR REPLACE INTO journal_recovery
            SELECT ?1,source_path,expected,recovered,reason FROM source.journal_recovery",
                [&source_database],
            )
            .map_err(|e| e.to_string())?;
        if damaged != 0 {
            tx.execute(
                "UPDATE events SET summary='Recovered · '||summary
                WHERE source_database=?1 AND summary NOT LIKE 'Recovered · %'",
                [&source_database],
            )
            .map_err(|e| e.to_string())?;
        }
    }
    if audit_details {
        tx.execute(
            "UPDATE events SET summary=summary||' · across rotations'
            WHERE source_database=?1 AND summary NOT LIKE '% · across rotations'
            AND source_sql_rowid IN (SELECT rowid FROM source.linux_audit WHERE spans_files=1)",
            [&source_database],
        )
        .map_err(|e| e.to_string())?;
    }
    let activity = matches!(parser, "macos-unified" | "macos-fsevents");
    let startup = parser == "macos-startup";
    let web = parser == "macos-web";
    let apps=parser=="macos-apps";
    let access=parser=="macos-access";
    let mac_files=parser=="macos-files";
    if mac_files{
        macos::files(&tx,&source_database).map_err(|e|format!("Mac file activity: {e}"))?;
        if !trash_inputs.is_empty() {
            crate::mac_files::trash::index_snapshots(&tx,&source_database,case_db,trash_inputs)
                .map_err(|e|format!("Mac snapshot comparison: {e}"))?;
        }
    }
    let mac_network=parser=="macos-network";
    let mac = parser.starts_with("macos-") && !activity && !startup && !web && !apps && !access && !mac_network && !mac_files;
    if mac_network || network_log {
        macos::network(&tx,&source_database,network_log).map_err(|e|format!("Mac network and devices: {e}"))?;
    }
    if access || access_log {
        macos::access(&tx,&source_database,access_log).map_err(|e|format!("Mac remote access: {e}"))?;
    }
    if apps || security_log {
        macos::apps(&tx,&source_database,security_log).map_err(|e|format!("Mac application evidence: {e}"))?;
    }
    if browser_job {
        browser::index(&tx, &source_database, primary_web, browser_context)
            .map_err(|e| format!("Browser activity index failed. {e}"))?;
    }
    if web {
        macos::web(&tx, &source_database, primary_web, browser_context)
            .map_err(|e| format!("Could not index Mac browser activity: {e}"))?;
    }
    if startup {
        macos::startup(&tx, &source_database)
            .map_err(|e| format!("Could not link Mac startup records: {e}"))?;
    }
    if activity {
        macos::activity(&tx, &source_database, parser)
            .map_err(|e| format!("Could not link Mac activity: {e}"))?;
    }
    if mac {
        macos::index(&tx, &source_database)
            .map_err(|e| format!("Could not link Mac records: {e}"))?;
    }
    if mac_recovery {
        crate::mac_recovery::index(&tx, &source_database, parser)
            .map_err(|e| format!("Mac evidence check failed: {e}"))?;
    }
    let fields: &[&str] = if activity || mac_network || mac_files {
        &["path", "process"]
    } else if mft_snapshot || journal || mac || startup || web || apps || access {
        &["path"]
    } else if matches!(
        parser,
        "linux-container" | "linux-container-log" | "linux-persistence" | "linux-processes"
    ) {
        &["host", "path", "user", "process"]
    } else {
        &[]
    };
    if fields.is_empty() {
        refresh_entities(&tx, &source_database)?;
    } else {
        // A log rotation generally affects just one path and host. Use the
        // existing normalized indexes instead of scanning unrelated events.
        for field in fields {
            tx.execute(&format!("WITH changed(value) AS (
                SELECT DISTINCT lower({field}) FROM events WHERE source_database=?1 AND {field}<>''
            ) INSERT INTO entities(entity_type,value,normalized_value,first_seen,last_seen,event_count)
                SELECT '{field}',min(e.{field}),c.value,min(vh_utc(e.timestamp_utc)),max(vh_utc(e.timestamp_utc)),count(*)
                FROM changed c CROSS JOIN events e WHERE lower(e.{field})=c.value
                GROUP BY c.value
                ON CONFLICT(entity_type,normalized_value) DO UPDATE SET value=excluded.value,
                first_seen=excluded.first_seen,last_seen=excluded.last_seen,event_count=excluded.event_count"),
                [&source_database]).map_err(|e|e.to_string())?;
        }
    }
    // Only the exact collection root and full ID can link Docker metadata
    // to a process. Never join by hostname, short ID, PID or display name.
    let mixed = context.is_some_and(|c| c.mixed_hosts);
    if cgroups || parser == "linux-container" || parser == "linux-container-log" || journal_ids {
        crate::container_evidence::index(
            &tx,
            parser,
            &source_database,
            context,
            log_recovery,
            metadata_recovery,
        )
        .map_err(|e| format!("Container evidence: {e}"))?;
    }
    if (cgroups || parser == "linux-container") && !mixed {
        tx.execute_batch("CREATE TABLE IF NOT EXISTS linux_container_index(
            scope TEXT,container_id TEXT,kind TEXT,source_database TEXT,source_row INTEGER,file TEXT,record INTEGER,
            process TEXT,pid INTEGER,privileged INTEGER,PRIMARY KEY(source_database,source_row)) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS idx_container_identity ON linux_container_index(scope,container_id,kind);")
            .map_err(|e|e.to_string())?;
        let sql = if cgroups {
            "INSERT OR REPLACE INTO linux_container_index
            SELECT scope,container_id,'membership',?1,rowid,source_path,line,process,pid,NULL
            FROM source.linux_cgroups WHERE runtime='docker'"
        } else {
            "INSERT OR REPLACE INTO linux_container_index
            SELECT scope,container_id,kind,?1,rowid,source_path,record,NULL,NULL,privileged FROM source.linux_containers"
        };
        tx.execute(sql, [&source_database])
            .map_err(|e| e.to_string())?;
    }
    // Isolate each source in a collection that contains conflicting host IDs.
    let isolated = mixed.then_some(&source_database);
    if activity {
        macos::activity_edges(&tx, parser).map_err(|e| e.to_string())?;
    } else if apps || access || mac_network || mac_files {
        tx.execute_batch("DROP TABLE mac_changed; DROP TABLE mac_affected;").map_err(|e|e.to_string())?;
    } else if web {
        macos::web_edges(&tx, primary_web).map_err(|e| e.to_string())?;
    } else if startup {
        macos::startup_edges(&tx).map_err(|e| e.to_string())?;
    } else if mac {
        macos::relationships(&tx).map_err(|e| e.to_string())?;
    } else if parser == "linux-container" {
        for sql in [
            "INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
            SELECT 'container',container_id||' @ '||coalesce(?1,scope),'configuration',source_path,kind,count(*)
            FROM source.linux_containers WHERE container_id IS NOT NULL GROUP BY 2,4,5",
            "INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
            SELECT 'container',container_id||' @ '||coalesce(?1,scope),'image',coalesce(image,image_id),'configured_image',count(*)
            FROM source.linux_containers WHERE container_id IS NOT NULL AND coalesce(image,image_id) IS NOT NULL GROUP BY 2,4",
            "INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
            SELECT 'container',container_id||' @ '||coalesce(?1,scope),'host path',host_path||' @ '||scope,'bind_mount',count(*)
            FROM source.linux_mounts WHERE container_id IS NOT NULL GROUP BY 2,4"
        ] {tx.execute(sql,[isolated]).map_err(|e|e.to_string())?;}
    } else if parser == "linux-container-log" {
        tx.execute("INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
            SELECT CASE WHEN container_id IS NULL THEN 'pod container' ELSE 'container' END,
            coalesce(container_id,namespace||'/'||pod||'/'||container||' ('||pod_uid||')')||' @ '||coalesce(?1,scope),
            'log',source_path,'recorded_output',min(time_utc),max(time_utc),count(*) FROM source.linux_container_logs
            HAVING count(*)>0",[isolated]).map_err(|e|e.to_string())?;
    } else if parser == "linux-persistence" {
        tx.execute_batch("INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
            SELECT CASE kind WHEN 'module_snapshot' THEN 'snapshot' ELSE 'configuration' END,source_path,
            CASE WHEN kind IN ('module_snapshot','module_config') THEN 'kernel module' ELSE 'path' END,
            target,kind,count(*) FROM source.linux_persistence WHERE target IS NOT NULL GROUP BY 1,2,3,4,5;")
            .map_err(|e|e.to_string())?;
    } else if parser == "linux-sessions" {
        // Keep only references and comparison fields. Scope the sequence to sibling
        // btmp/wtmp files, even when two collections report the same host name.
        tx.execute_batch("CREATE TABLE IF NOT EXISTS linux_login_index(
            folder TEXT,account TEXT,ip TEXT,stamp INTEGER,accepted INTEGER,pid INTEGER,terminal TEXT,
            file TEXT,source_database TEXT,source_offset INTEGER,PRIMARY KEY(source_database,source_offset)) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS idx_linux_sequence ON linux_login_index(folder,account,ip,stamp,accepted);")
            .map_err(|e|e.to_string())?;
        use rusqlite::OptionalExtension;
        let src: Option<String> = tx
            .query_row(
                "SELECT source_path FROM source.linux_sessions LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if let Some(folder) = src
            .as_deref()
            .and_then(|p| Path::new(p).parent())
            .filter(|_| !context.is_some_and(|c| c.mixed_hosts))
        {
            tx.execute("INSERT OR IGNORE INTO linux_login_index
                SELECT ?1,account,remote_ip,epoch_seconds*1000000+microseconds,kind='login_session',pid,terminal,
                source_path,?2,source_offset FROM source.linux_sessions
                WHERE kind IN ('login_failed','login_session') AND account IS NOT NULL AND remote_ip IS NOT NULL AND time_utc IS NOT NULL",
                params![folder.to_string_lossy(),source_database]).map_err(|e|e.to_string())?;
        }
        tx.execute_batch("INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
            SELECT CASE WHEN coalesce(remote_ip,remote_host) IS NULL THEN 'login file' ELSE 'remote host' END,
            coalesce(remote_ip,remote_host,source_path),'session',coalesce(account,'UID '||uid,terminal,kind)||' @ '||source_path,
            kind,min(time_utc),max(time_utc),count(*) FROM source.linux_sessions GROUP BY 1,2,4,5;").map_err(|e|e.to_string())?;
    } else if parser == "linux-processes" {
        tx.execute_batch("INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
            SELECT CASE WHEN parent_name IS NULL THEN 'snapshot' ELSE 'process' END,
            CASE WHEN parent_name IS NULL THEN snapshot ELSE parent_name||' ('||parent_pid||') @ '||snapshot END,
            'process',process||' ('||pid||') @ '||snapshot,CASE WHEN parent_name IS NULL THEN 'observed' ELSE 'parent_of' END,1
            FROM source.linux_processes;
            INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
            SELECT 'process',process||' ('||pid||') @ '||snapshot,'socket',
            protocol||' '||coalesce(src_address,'address unresolved')||' port '||src_port||
            CASE WHEN dst_port>0 THEN ' peer '||coalesce(dst_address,'address unresolved')||' port '||dst_port ELSE '' END
            ||' · inode '||inode||' @ '||snapshot,'holds_socket',count(*) FROM source.linux_sockets GROUP BY 2,4;").map_err(|e|e.to_string())?;
        if cgroups {
            tx.execute("INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
                SELECT 'process',process||' ('||pid||') @ '||snapshot,'container',
                container_id||' @ '||coalesce(?1,scope),'cgroup_member',1 FROM source.linux_cgroups",
                [isolated]).map_err(|e|e.to_string())?;
        }
    } else if parser == "linux-access" {
        tx.execute_batch("INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
            SELECT 'configuration',coalesce(account||' @ ','')||source_path,
            CASE kind WHEN 'authorized_key' THEN 'SSH key' WHEN 'sudo_grant' THEN 'sudo entry' ELSE 'path' END,
            CASE WHEN kind='sudo_grant' THEN host_scope||coalesce(' as '||run_as,'')||coalesce(' '||password_tag,'')||' '||program
            ELSE coalesce(fingerprint,program) END,kind,count(*) FROM source.linux_access GROUP BY 2,3,4,5;").map_err(|e|e.to_string())?;
    } else if parser == "linux-packages" {
        tx.execute_batch("INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
            SELECT 'package log',source_path,'package',package||coalesce(':'||architecture,''),'records_'||action,
                min(time_utc),max(time_utc),count(*) FROM source.linux_packages GROUP BY 2,4,5;").map_err(|e|e.to_string())?;
    } else if parser == "linux-network" {
        tx.execute_batch("INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
            SELECT 'network file',source_path,
                CASE WHEN name IS NOT NULL THEN 'name' WHEN protocol IS NULL THEN 'address' ELSE 'endpoint' END,
                CASE WHEN name IS NOT NULL THEN name||coalesce(' · '||src_address,'')
                    WHEN kind GLOB 'firewall_*' THEN protocol||' '||src_address||' to '||dst_address||coalesce(' port '||dst_port,'')
                    WHEN protocol IS NOT NULL THEN protocol||' '||coalesce(src_address,'address unresolved')||' port '||src_port||
                        CASE WHEN dst_port>0 THEN ' peer '||coalesce(dst_address,'address unresolved')||' port '||dst_port ELSE '' END
                    ELSE src_address END,kind,min(time_utc),max(time_utc),count(*)
            FROM source.linux_network GROUP BY 2,3,4,5;").map_err(|e|e.to_string())?;
    } else if parser == "linux-files" {
        tx.execute_batch("INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
            SELECT 'desktop file',source_path,'path',path,kind,min(time_utc),max(time_utc),count(*)
            FROM source.linux_files GROUP BY 2,4,5;").map_err(|e|e.to_string())?;
    } else if matches!(parser, "linux-history" | "linux-cron" | "linux-unit") {
        // Keep each collected file as the origin. The same unit name can
        // appear on unrelated hosts and in separate user configurations.
        tx.execute_batch("INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
            SELECT 'collection file',source_path,
                CASE WHEN target_unit IS NOT NULL THEN 'unit' WHEN program IS NOT NULL THEN 'program' ELSE 'record' END,
                coalesce(target_unit,program,unit_name,account,shell,'cron'),
                CASE WHEN kind='saved_command' THEN 'history_mentions'
                     WHEN kind='cron_entry' THEN 'cron_lists'
                     WHEN kind IN ('timer_definition','timer_override') THEN 'timer_references'
                     ELSE 'service_lists' END,
                min(time_utc),max(time_utc),count(*)
            FROM source.linux_activity GROUP BY 2,3,4,5;")
            .map_err(|e|e.to_string())?;
    } else if parser == "linux-system" {
        tx.execute_batch("INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
          SELECT 'collection file',source_path,
            CASE kind WHEN 'local_account' THEN 'user' WHEN 'local_group' THEN 'group' WHEN 'host_name' THEN 'host' ELSE 'distribution' END,
            coalesce(account,group_name,hostname,distribution),'lists',count(*) FROM source.linux_system GROUP BY 2,3,4;
          INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
          SELECT 'user',j.value,'group',s.group_name,'listed_member',count(*)
            FROM source.linux_system s,json_each(s.members) j WHERE s.kind='local_group' GROUP BY 2,4;")
            .map_err(|e|e.to_string())?;
    } else if parser == "linux-audit" {
        tx.execute_batch("INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
            SELECT 'audit file',source_path,'event type',kind,'records',min(time_utc),max(time_utc),count(*)
            FROM source.linux_audit GROUP BY 2,4;
            INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
            SELECT 'audit file',source_path,'path',path,kind,min(time_utc),max(time_utc),count(*)
            FROM source.linux_audit WHERE kind GLOB 'audit_path_*' AND path<>'' GROUP BY 2,4,5;
            CREATE TABLE IF NOT EXISTS linux_exec_edges(
                source_db TEXT,actor TEXT,program TEXT,first_seen TEXT,last_seen TEXT,total INTEGER,
                PRIMARY KEY(source_db,actor,program)) WITHOUT ROWID;").map_err(|e|e.to_string())?;
        // A user can run the same program on either side of a rotation. Keep
        // each parser database's contribution so re-reading it is idempotent.
        tx.execute("INSERT OR REPLACE INTO linux_exec_edges
            SELECT ?1,uid||' @ '||coalesce(host,source_path),executable,min(time_utc),max(time_utc),count(*)
            FROM source.linux_audit WHERE kind='audit_exec_success' AND executable<>'' AND uid IS NOT NULL
            GROUP BY 2,3", [&source_database]).map_err(|e|e.to_string())?;
        tx.execute_batch("INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
            SELECT 'UID',actor,'program',program,'executed',min(first_seen),max(last_seen),sum(total)
            FROM linux_exec_edges GROUP BY actor,program;").map_err(|e|e.to_string())?;
    } else if matches!(parser, "linux-auth" | "linux-journal") {
        let table = if parser == "linux-journal" {
            tx.execute_batch("INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
                SELECT 'journal file',source_path,
                    CASE WHEN unit IS NOT NULL THEN 'unit' WHEN process IS NOT NULL THEN 'process' ELSE 'boot' END,
                    coalesce(unit,process,boot_id),'records',min(time_utc),max(time_utc),count(*)
                FROM source.linux_journal GROUP BY 2,3,4;").map_err(|e|e.to_string())?;
            "linux_journal"
        } else {
            "linux_auth"
        };
        // An authentication decision does not establish an interactive session.
        // Roll up contributions from all rotations and keep re-opening the
        // same parser database idempotent.
        tx.execute_batch("CREATE TABLE IF NOT EXISTS linux_auth_edges(
            source_db TEXT,kind TEXT,actor TEXT,endpoint TEXT,first_seen TEXT,last_seen TEXT,total INTEGER,
            PRIMARY KEY(source_db,kind,actor,endpoint)) WITHOUT ROWID;")
            .map_err(|e|e.to_string())?;
        tx.execute(&format!("INSERT OR REPLACE INTO linux_auth_edges
            SELECT ?1,kind,coalesce(remote_ip,account),coalesce(target_account,account)||'@'||coalesce(host,source_path),
                min(time_utc),max(time_utc),count(*) FROM source.{table} WHERE account IS NOT NULL GROUP BY 2,3,4"),
            [&source_database]).map_err(|e|e.to_string())?;
        tx.execute_batch("INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
            SELECT CASE WHEN kind IN ('ssh_failed','ssh_accepted') THEN 'IP' ELSE 'user' END,actor,
                'account',endpoint,kind,min(first_seen),max(last_seen),sum(total) FROM linux_auth_edges
            GROUP BY kind,actor,endpoint;")
            .map_err(|e|e.to_string())?;
    } else if mft_snapshot {
        tx.execute_batch("INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
            SELECT 'MFT',s.source_path,'folder',substr(r.reconstructed_path,1,length(r.reconstructed_path)-length(r.file_name)),
                   'contains_entries',count(*) FROM source.mft_records r CROSS JOIN source.mft_source s
            WHERE r.reconstructed_path IS NOT NULL AND r.record_number<>5 GROUP BY 2,4;")
            .map_err(|e|e.to_string())?;
    } else if journal {
        tx.execute_batch("INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
            SELECT 'journal',s.journal_path,'change',j.reason,'records_change',min(j.timestamp),max(j.timestamp),count(*)
            FROM source.journal_events j CROSS JOIN source.journal_source s WHERE j.reason<>'' GROUP BY 2,4;")
            .map_err(|e|e.to_string())?;
    } else {
        refresh_relationships(&tx, &source_database)?;
    }
    if parser == "srum" {
        tx.execute("INSERT INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
            SELECT 'user',user,'application',coalesce(path,process),'network_usage',min(vh_utc(timestamp_utc)),max(vh_utc(timestamp_utc)),count(*)
            FROM events WHERE event_type='srum_network' AND (user,coalesce(path,process)) IN
                (SELECT user,coalesce(path,process) FROM events WHERE source_database=?1 AND user<>'' AND coalesce(path,process)<>'')
            GROUP BY user,coalesce(path,process)
            ON CONFLICT(source_type,source_value,target_type,target_value,relation)
            DO UPDATE SET first_seen=excluded.first_seen,last_seen=excluded.last_seen,event_count=excluded.event_count",
            [&source_database]).map_err(|e|e.to_string())?;
    }
    if parser == "windows-search" {
        tx.execute_batch("INSERT OR IGNORE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
            SELECT 'search_index',source_path,'folder',folder,'indexed_folder',count(*)
            FROM source.search_items WHERE folder<>'' GROUP BY source_path,folder").map_err(|e|e.to_string())?;
    }
    if parser == "timeline" {
        tx.execute_batch("INSERT OR IGNORE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
            SELECT 'timeline',source_path,'application',coalesce(app,app_name),'recorded_activity',count(*)
            FROM source.timeline_activity WHERE source_table='Activity' AND status IS NOT 3 AND activity_type IN (5,6)
            AND coalesce(app,app_name)<>'' GROUP BY source_path,coalesce(app,app_name)").map_err(|e|e.to_string())?;
    }
    if parser == "pca" {
        tx.execute_batch("INSERT OR IGNORE INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
            SELECT 'launch_dictionary',source_path,'path',program,'last_launch',min(time_utc),max(time_utc),count(*)
            FROM source.pca_records WHERE kind='pca_launch' AND program<>'' GROUP BY source_path,program").map_err(|e|e.to_string())?;
    }
    if network {
        tx.execute_batch("INSERT OR IGNORE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
            SELECT 'network',coalesce(n.profile_name,'Network')||' '||n.profile_guid,'gateway',s.gateway_mac,'recorded_gateway',count(*)
            FROM source.registry_networks n JOIN source.registry_signatures s ON n.hive=s.hive AND n.profile_guid=s.profile_guid COLLATE NOCASE
            WHERE s.gateway_mac<>'' AND s.gateway_mac<>'00:00:00:00:00:00' GROUP BY 2,4").map_err(|e|e.to_string())?;
    }
    if parser == "wmi" {
        tx.execute_batch("INSERT OR IGNORE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
            SELECT 'wmi_filter',namespace||':'||filter_ref,'wmi_consumer',namespace||':'||consumer_ref,'bound_to',count(*)
            FROM source.wmi_subscriptions WHERE kind='binding' AND filter_ref<>'' AND consumer_ref<>'' GROUP BY 2,4").map_err(|e|e.to_string())?;
    }
    if parser == "ntfs-log" {
        tx.execute_batch("INSERT OR IGNORE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
            SELECT 'ntfs_log',r.source_path,'file_name',json_extract(j.value,'$.name'),'recorded_name',count(distinct r.lsn)
            FROM source.ntfs_log_records r JOIN json_each(r.redo_names) j WHERE json_extract(j.value,'$.name')<>'' GROUP BY 2,4").map_err(|e|e.to_string())?;
    }
    if parser == "registry" {
        tx.execute("INSERT INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
            SELECT 'user',user,'host',host,'saved_rdp_target',NULL,NULL,count(*)
            FROM events WHERE artifact_type IN ('rdp_history','rdp_server') AND (user,host) IN
                (SELECT user,host FROM events WHERE source_database=?1 AND user<>'' AND host<>'')
            GROUP BY user,host
            ON CONFLICT(source_type,source_value,target_type,target_value,relation)
            DO UPDATE SET event_count=excluded.event_count",
            [&source_database]).map_err(|e|e.to_string())?;
    }
    if matches!(
        parser,
        "powershell-history" | "browser-history" | "registry"
    ) {
        // A profile path describes the collection, not an authenticated session.
        tx.execute("INSERT INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
            SELECT 'user',user,'path',path,
              CASE WHEN source_table='registry_history' THEN 'profile_references' ELSE 'profile_contains' END,
              min(vh_utc(timestamp_utc)),max(vh_utc(timestamp_utc)),count(*)
            FROM events WHERE source_table IN ('powershell_history','browser_visits','registry_history','browser_items')
              AND user<>'' AND path<>'' AND (user,path) IN
                (SELECT user,path FROM events WHERE source_database=?1 AND user<>'' AND path<>'')
            GROUP BY user,path,5
            ON CONFLICT(source_type,source_value,target_type,target_value,relation)
            DO UPDATE SET first_seen=excluded.first_seen,last_seen=excluded.last_seen,event_count=excluded.event_count",
            [&source_database]).map_err(|e|e.to_string())?;
    }
    tx.commit().map_err(|e| e.to_string())?;
    Ok(inserted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn normalizes_event_log_and_entities() {
        let root = std::env::temp_dir().join(format!("vamphunt-normalize-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("PROCESSED/evtx")).unwrap();
        fs::create_dir(root.join("DATABASE")).unwrap();
        let source_path = root.join("PROCESSED/evtx/evtx.db");
        let case_path = root.join("DATABASE/vamphunt.db");
        let source = Connection::open(&source_path).unwrap();
        source.execute_batch("CREATE TABLE evtx_events(SourceFile TEXT,RecordID INTEGER,EventID INTEGER,Provider TEXT,Channel TEXT,Computer TEXT,UserID TEXT,Level TEXT,Task TEXT,Opcode TEXT,Keywords TEXT,EventTimestampUTC TEXT,EventData TEXT,RawJSON TEXT); INSERT INTO evtx_events VALUES('Security.evtx',42,4624,'Microsoft-Windows-Security-Auditing','Security','WS-042','S-1-5-21','0',NULL,NULL,NULL,'2026-09-02T10:00:00Z',NULL,'{}');").unwrap();
        source.execute_batch("CREATE TABLE evtx_activity(source_file TEXT,record_id INTEGER,kind TEXT,account TEXT,summary TEXT);
            INSERT INTO evtx_activity VALUES('Security.evtx',42,'logon_success','Mira','Successful logon')").unwrap();
        drop(source);
        assert_eq!(normalize("evtx", &source_path, &case_path).unwrap(), 1);
        let case = Connection::open(&case_path).unwrap();
        let event: (String, String) = case
            .query_row("SELECT host,event_type FROM events", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!(event, ("WS-042".into(), "logon_success".into()));
        let entities: i64 = case
            .query_row("SELECT count(*) FROM entities", [], |r| r.get(0))
            .unwrap();
        assert_eq!(entities, 2);
        let relationships: i64 = case
            .query_row("SELECT count(*) FROM relationships", [], |r| r.get(0))
            .unwrap();
        assert_eq!(relationships, 1);
        drop(case);

        let second_source_path = root.join("PROCESSED/evtx/evtx-second.db");
        let second_source = Connection::open(&second_source_path).unwrap();
        second_source.execute_batch("CREATE TABLE evtx_events(SourceFile TEXT,RecordID INTEGER,EventID INTEGER,Provider TEXT,Channel TEXT,Computer TEXT,UserID TEXT,Level TEXT,Task TEXT,Opcode TEXT,Keywords TEXT,EventTimestampUTC TEXT,EventData TEXT,RawJSON TEXT); INSERT INTO evtx_events VALUES('Security.evtx',43,4624,'Microsoft-Windows-Security-Auditing','Security','ws-042','s-1-5-21','0',NULL,NULL,NULL,'2026-09-02T11:00:00Z',NULL,'{}');").unwrap();
        second_source.execute_batch("CREATE TABLE evtx_activity(source_file TEXT,record_id INTEGER,kind TEXT,account TEXT,summary TEXT);
            INSERT INTO evtx_activity VALUES('Security.evtx',43,'remote_logon','mira','Remote interactive logon')").unwrap();
        drop(second_source);
        assert_eq!(
            normalize("evtx", &second_source_path, &case_path).unwrap(),
            1
        );
        assert_eq!(
            normalize("evtx", &second_source_path, &case_path).unwrap(),
            0
        );
        let case = Connection::open(&case_path).unwrap();
        let entity_events: i64 = case
            .query_row(
                "SELECT event_count FROM entities WHERE entity_type='host' AND normalized_value='ws-042'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(entity_events, 2);
        let relationship_events: i64 = case
            .query_row(
                "SELECT event_count FROM relationships WHERE relation='logged_on'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(relationship_events, 2);
        drop(case);
        let source =
            crate::investigation::event_source_record(root.display().to_string(), 1).unwrap();
        assert_eq!(source.table, "evtx_events");
        assert_eq!(
            source.fields.get("Provider").unwrap(),
            "Microsoft-Windows-Security-Auditing"
        );
        fs::remove_dir_all(root).unwrap();
    }
}

use super::*;

pub(in crate::detections) fn macos(
    db: &Connection,
    pack: &CorrelationPack,
) -> Result<usize, String> {
    if !table_exists(db, "macos_index") {
        return Ok(0);
    }
    let mut total = file_changes(db, pack)?
        + startup(db, pack)?
        + downloads(db, pack)?
        + applications(db, pack)?
        + access(db, pack)?
        + network(db, pack)?
        + files(db, pack)?;
    for (kind, predicate) in [
        ("macos_extra_root", "u.uid=0 AND u.account<>'root'"),
        ("macos_hidden_admin", "u.uid>=500 AND u.hidden=1"),
    ] {
        let Some(rule) = rule_by_kind(pack, kind) else {
            continue;
        };
        let mut stmt=db.prepare(&format!("SELECT u.scope,u.account,u.uid,u.uuid,e.source_database,e.source_sql_rowid,e.path
            FROM macos_index u JOIN events e ON e.id=u.event_id WHERE u.kind='macos_account' AND {predicate}
            ORDER BY u.event_id")).map_err(|e|e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    SourceRef {
                        database: r.get(4)?,
                        table: "macos_records".into(),
                        rowid: r.get(5)?,
                    },
                    r.get::<_, Option<String>>(6)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        let mut matched = 0;
        for row in rows {
            let (scope, account, uid, uuid, reference, home) = row.map_err(|e| e.to_string())?;
            let mut refs = vec![reference];
            let mut evidence = json!({"account":account,"uid":uid,"directory_uuid":uuid,"path":home,
                "collection":crate::paths::readable(&scope)});
            if kind == "macos_hidden_admin" {
                let mut members=db.prepare_cached("SELECT e.source_database,e.source_sql_rowid,m.member_uuid IS NOT NULL
                    FROM macos_index m JOIN events e ON e.id=m.event_id
                    WHERE m.scope=?1 AND m.kind='macos_group_member' AND m.group_name='admin' AND
                    ((m.member_uuid=?3 AND NOT EXISTS(SELECT 1 FROM macos_index a WHERE a.scope=?1
                        AND a.kind='macos_account' AND a.uuid=?3 AND a.account<>?2))
                    OR (m.account=?2 AND NOT EXISTS(SELECT 1 FROM macos_index a WHERE a.scope=?1
                        AND a.kind='macos_account' AND a.account=?2 AND (a.uuid IS NOT ?3 OR a.uid<>?4))))
                    ORDER BY m.event_id LIMIT 16").map_err(|e|e.to_string())?;
                let items = members
                    .query_map(params![scope, account, uuid, uid], |r| {
                        Ok((
                            SourceRef {
                                database: r.get(0)?,
                                table: "macos_records".into(),
                                rowid: r.get(1)?,
                            },
                            r.get::<_, bool>(2)?,
                        ))
                    })
                    .map_err(|e| e.to_string())?;
                let mut by_uuid = false;
                let mut by_name = false;
                for item in items {
                    let (s, is_uuid) = item.map_err(|e| e.to_string())?;
                    by_uuid |= is_uuid;
                    by_name |= !is_uuid;
                    refs.push(s);
                }
                if refs.len() == 1 {
                    continue;
                }
                evidence["group"] = json!("admin");
                evidence["hidden"] = json!(true);
                evidence["matched_by"] = json!(match (by_name, by_uuid) {
                    (true, true) => "Short name and directory UUID",
                    (true, false) => "Short name",
                    _ => "Directory UUID",
                });
            }
            let target = format!("{account} (UID {uid}) | {}", crate::paths::readable(&scope));
            total += insert_source_lead(db, rule, &target, evidence, &refs, &[])?;
            matched += 1;
            if matched >= MAX_LEADS_PER_RULE {
                break;
            }
        }
    }
    Ok(total)
}

fn file_changes(db: &Connection, pack: &CorrelationPack) -> Result<usize, String> {
    if !table_exists(db, "mac_file_changes") {
        return Ok(0);
    }
    let mut q = db
        .prepare(
            "SELECT f.scope,f.path,f.actions,f.flags,f.sequence,f.file_id,f.locator,
        f.source_path,e.source_database,e.source_sql_rowid,f.event_id FROM mac_file_changes f
        JOIN events e ON e.id=f.event_id ORDER BY f.event_id",
        )
        .map_err(|e| e.to_string())?;
    let mut rows = q.query([]).map_err(|e| e.to_string())?;
    let mut counts = HashMap::new();
    let mut total = 0;
    while let Some(row) = rows.next().map_err(|e| e.to_string())? {
        let get = |i| row.get::<_, String>(i).map_err(|e| e.to_string());
        let path = get(1)?;
        let s = path.trim_start_matches('/');
        let s = s.strip_prefix("System/Volumes/Data/").unwrap_or(s);
        let kind = if s.ends_with("/.ssh/authorized_keys") {
            "macos_authorized_keys_change"
        } else if matches!(s, "private/etc/sudoers" | "etc/sudoers")
            || ["private/etc/sudoers.d/", "etc/sudoers.d/"]
                .iter()
                .any(|d| {
                    s.strip_prefix(d)
                        .is_some_and(|f| !f.is_empty() && !f.contains('/'))
                })
        {
            "macos_sudoers_change"
        } else {
            continue;
        };
        let Some(rule) = rule_by_kind(pack, kind) else {
            continue;
        };
        let flags = get(3)?;
        let bits = u32::from_str_radix(flags.trim_start_matches("0x"), 16).unwrap_or_default();
        if bits & 0x01000000 != 0 || bits & 0x413b == 0 {
            continue;
        }
        let count = counts.entry(kind).or_insert(0);
        if *count >= MAX_LEADS_PER_RULE {
            continue;
        }
        *count += 1;
        let id = get(4)?;
        let source = SourceRef {
            database: get(8)?,
            table: "macos_activity".to_owned(),
            rowid: row.get(9).map_err(|e| e.to_string())?,
        };
        let mut evidence = json!({"path":path,"actions":get(2)?,"flags":flags,"event_id":id,
            "file_id":row.get::<_,Option<String>>(5).map_err(|e|e.to_string())?,
            "location":get(6)?,"journal":get(7)?,"collection":get(0)?});
        let mut sources = vec![source];
        if let Some(context) = crate::mac_recovery::review(
            db,
            row.get(10).map_err(|e| e.to_string())?,
            "macos_fsevent",
        )
        .map_err(|e| e.to_string())?
        {
            evidence["support"] = json!(context.confidence);
            evidence["assessment"] = json!(context.reason);
            if !context.details.is_empty() {
                evidence["additional_checks"] = json!(context.details.join(" / "));
            }
            for link in context.links {
                let reference=db.query_row("SELECT source_database,source_table,source_sql_rowid FROM events WHERE id=?",[link.event_id],|r|Ok(SourceRef{database:r.get(0)?,table:r.get(1)?,rowid:r.get(2)?})).map_err(|e|e.to_string())?;
                evidence[link.role.to_lowercase().replace(' ', "_")] = json!(link.summary);
                sources.push(reference);
            }
        }
        total += insert_source_lead(
            db,
            rule,
            &format!("{path} | Event {id} | {}", get(0)?),
            evidence,
            &sources,
            &[],
        )?;
    }
    Ok(total)
}

fn startup(db: &Connection, pack: &CorrelationPack) -> Result<usize, String> {
    let mut q=db.prepare("SELECT e.id,e.event_type,e.path,e.user,e.summary,m.scope
        FROM macos_index m JOIN events e ON e.id=m.event_id
        WHERE m.kind IN ('macos_login_hook','macos_logout_hook','macos_launch_agent','macos_launch_daemon','macos_launch_job','macos_background_login','macos_login_item')
        ORDER BY e.id").map_err(|e|e.to_string())?;
    let mut rows = q.query([]).map_err(|e| e.to_string())?;
    let mut totals = HashMap::new();
    let mut total = 0;
    while let Some(row) = rows.next().map_err(|e| e.to_string())? {
        let get = |i| row.get::<_, String>(i).map_err(|e| e.to_string());
        let id = row.get::<_, i64>(0).map_err(|e| e.to_string())?;
        let kind = get(1)?;
        let Some(path) = row.get::<_, Option<String>>(2).map_err(|e| e.to_string())? else {
            continue;
        };
        let key = if matches!(kind.as_str(), "macos_login_hook" | "macos_logout_hook") {
            "macos_session_hook"
        } else {
            let Some(p) = crate::mac_recovery::path_key(&path).filter(|_| path.starts_with('/'))
            else {
                continue;
            };
            let temp = p.starts_with("private/tmp/") || p.starts_with("private/var/tmp/");
            let downloads = p
                .strip_prefix("Users/")
                .and_then(|s| s.split_once('/'))
                .is_some_and(|(_, s)| s.starts_with("Downloads/"));
            if !temp && !downloads {
                continue;
            }
            match kind.as_str() {
                "macos_launch_agent" | "macos_launch_daemon" | "macos_launch_job" => {
                    "macos_launch_location"
                }
                "macos_background_login" | "macos_login_item" => "macos_login_location",
                _ => continue,
            }
        };
        let Some(rule) = rule_by_kind(pack, key) else {
            continue;
        };
        let n = totals.entry(key).or_insert(0);
        if *n >= MAX_LEADS_PER_RULE {
            continue;
        }
        *n += 1;
        let mut evidence = json!({"configuration":get(4)?,"path":path,"collection":get(5)?,
            "account":row.get::<_,Option<String>>(3).map_err(|e|e.to_string())?});
        let mut refs = vec![];
        let mut ids = vec![id];
        if let Some(review) =
            crate::mac_startup::review(db, id, &kind).map_err(|e| e.to_string())?
        {
            evidence["support"] = json!(review.confidence);
            evidence["assessment"] = json!(review.reason);
            evidence["settings"] = json!(review.details);
            for link in review.links {
                evidence[link.role.to_lowercase().replace(' ', "_")] = json!(link.summary);
                ids.push(link.event_id);
            }
        }
        for item in ids {
            refs.push(
                db.query_row(
                    "SELECT source_database,source_table,source_sql_rowid FROM events WHERE id=?",
                    [item],
                    |r| {
                        Ok(SourceRef {
                            database: r.get(0)?,
                            table: r.get(1)?,
                            rowid: r.get(2)?,
                        })
                    },
                )
                .map_err(|e| e.to_string())?,
            );
        }
        total += insert_source_lead(
            db,
            rule,
            &format!("{path} | Event {id} | {}", get(5)?),
            evidence,
            &refs,
            &[],
        )?;
    }
    Ok(total)
}

fn downloads(db: &Connection, pack: &CorrelationPack) -> Result<usize, String> {
    let Some(rule) = rule_by_kind(pack, "macos_disguised_download") else {
        return Ok(0);
    };
    if !table_exists(db, "mac_web_index") {
        return Ok(0);
    }
    let mut q=db.prepare("SELECT event_id,target,browser,profile,scope,account,state FROM mac_web_index WHERE kind='macos_web_download' AND target IS NOT NULL ORDER BY event_id").map_err(|e|e.to_string())?;
    let mut rows = q.query([]).map_err(|e| e.to_string())?;
    let mut total = 0;
    let mut checked = 0;
    while let Some(r) = rows.next().map_err(|e| e.to_string())? {
        let path: String = r.get(1).map_err(|e| e.to_string())?;
        let file = path.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
        let mut parts = file.rsplitn(3, '.');
        if !matches!(parts.next(), Some("app" | "pkg" | "dmg"))
            || !matches!(
                parts.next(),
                Some(
                    "pdf"
                        | "doc"
                        | "docx"
                        | "xls"
                        | "xlsx"
                        | "txt"
                        | "rtf"
                        | "ppt"
                        | "pptx"
                        | "pages"
                )
            )
            || parts.next().is_none_or(str::is_empty)
        {
            continue;
        }
        if checked >= MAX_LEADS_PER_RULE {
            break;
        }
        checked += 1;
        let id: i64 = r.get(0).map_err(|e| e.to_string())?;
        let field = |i| r.get::<_, Option<String>>(i).map_err(|e| e.to_string());
        let mut evidence = json!({"path":path,"browser":field(2)?,"profile":field(3)?,"collection":field(4)?,"account":field(5)?,"download_state":r.get::<_,Option<i64>>(6).map_err(|e|e.to_string())?});
        let mut ids = vec![id];
        if let Some(review) =
            crate::mac_web::review(db, id, "macos_web_download").map_err(|e| e.to_string())?
        {
            evidence["assessment"] = json!(review.reason);
            evidence["details"] = json!(review.details);
            for item in review.links {
                ids.push(item.event_id);
            }
        }
        let mut refs = Vec::new();
        for event in &ids {
            let reference = db
                .query_row(
                    "SELECT source_database,source_table,source_sql_rowid FROM events WHERE id=?",
                    [event],
                    |r| {
                        let database = r.get(0)?;
                        let table = r.get(1)?;
                        Ok(r.get::<_, Option<i64>>(2)?.map(|rowid| SourceRef {
                            database,
                            table,
                            rowid,
                        }))
                    },
                )
                .map_err(|e| e.to_string())?;
            if let Some(reference) = reference {
                refs.push(reference)
            }
        }
        total += insert_source_lead(
            db,
            rule,
            &format!("{path} | Event {id}"),
            evidence,
            &refs,
            &ids,
        )?;
    }
    Ok(total)
}

fn applications(db: &Connection, pack: &CorrelationPack) -> Result<usize, String> {
    if !table_exists(db, "mac_apps") {
        return Ok(0);
    }
    let mut total = 0;
    for (rule_name, kind) in [
        ("macos_xprotect_signature", "macos_app_xprotect_signature"),
        ("macos_gatekeeper_rejection", "macos_app_reject"),
        ("macos_startup_permission", "macos_app_permission"),
    ] {
        let Some(rule) = rule_by_kind(pack, rule_name) else {
            continue;
        };
        if kind == "macos_app_permission" && !table_exists(db, "mac_startup_index") {
            continue;
        }
        let mut q=db.prepare("SELECT event_id,coalesce(bundle,path,service,locator),state,service,account,stamp FROM mac_apps
 WHERE kind=? AND (kind<>'macos_app_permission' OR (state='Allowed' AND service IN
 ('kTCCServiceAccessibility','kTCCServiceSystemPolicyAllFiles','kTCCServiceListenEvent','kTCCServiceScreenCapture','kTCCServicePostEvent')))
 ORDER BY event_id").map_err(|e|e.to_string())?;
        let mut rows = q.query([kind]).map_err(|e| e.to_string())?;
        let mut matches = 0;
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let id: i64 = row.get(0).map_err(|e| e.to_string())?;
            let field = |n| row.get::<_, Option<String>>(n).map_err(|e| e.to_string());
            let Some(review) = crate::mac_apps::review(db, id).map_err(|e| e.to_string())? else {
                continue;
            };
            if kind == "macos_app_permission"
                && !review
                    .links
                    .iter()
                    .any(|l| l.role == "Configured startup target")
            {
                continue;
            }
            let mut ids = vec![id];
            ids.extend(review.links.iter().map(|l| l.event_id));
            let mut refs = Vec::new();
            for i in &ids {
                let source=db.query_row("SELECT source_database,source_table,source_sql_rowid FROM events WHERE id=?",[i],
 |r|Ok(SourceRef{database:r.get(0)?,table:r.get(1)?,rowid:r.get(2)?})).map_err(|e|e.to_string())?;
                refs.push(source)
            }
            let target = field(1)?.unwrap_or_default();
            let evidence = json!({"item":target,"status":field(2)?,"service_or_signature":field(3)?,"account":field(4)?,"recorded_utc":field(5)?,
 "assessment":review.reason,"details":review.details,"related_records":review.links});
            total += insert_source_lead(
                db,
                rule,
                &format!("{target} | Event {id}"),
                evidence,
                &refs,
                &ids,
            )?;
            matches += 1;
            if matches >= MAX_LEADS_PER_RULE {
                break;
            }
        }
    }
    Ok(total)
}

fn access(db: &Connection, pack: &CorrelationPack) -> Result<usize, String> {
    if !table_exists(db, "mac_access") {
        return Ok(0);
    }
    let mut total = 0;
    for (name,predicate) in [
        ("macos_remote_retries","kind IN ('macos_access_ssh_ok','macos_access_screen_ok') AND account<>'' AND stamp IS NOT NULL AND peer<>''"),
        ("macos_sudo_unrestricted","kind='macos_access_grant' AND setting='NOPASSWD' AND program='ALL' AND peer='ALL' AND target IN ('ALL','ALL:ALL','root')"),
        ("macos_temporary_startup","kind='macos_access_startup' AND (program GLOB '/tmp/*' OR program GLOB '/private/tmp/*' OR program GLOB '/var/tmp/*' OR program GLOB '/private/var/tmp/*')"),
        ("macos_root_ssh","kind='macos_access_ssh_ok' AND account='root'"),
    ]{
        let Some(rule)=rule_by_kind(pack,name)else{continue};
        let mut q=db.prepare(&format!("SELECT event_id,account,peer,method,program,target,stamp,kind,setting,fingerprint FROM mac_access WHERE {predicate} ORDER BY event_id")).map_err(|e|e.to_string())?;
        let mut rows=q.query([]).map_err(|e|e.to_string())?;
        let mut found=0;
        while let Some(row)=rows.next().map_err(|e|e.to_string())?{
            let id:i64=row.get(0).map_err(|e|e.to_string())?;
            let field=|n|row.get::<_,Option<String>>(n).map_err(|e|e.to_string());
            let Some(review)=crate::mac_access::review(db,id).map_err(|e|e.to_string())? else{continue};
            if name=="macos_remote_retries" && review.links.iter().filter(|l|l.role=="Earlier failed authentication").count()<3{continue}
            let mut ids=vec![id];
            ids.extend(review.links.iter().map(|l|l.event_id));
            let mut refs=Vec::new();
            for event in &ids{
                refs.push(db.query_row("SELECT source_database,source_table,source_sql_rowid FROM events WHERE id=?",[event],
                    |r|Ok(SourceRef{database:r.get(0)?,table:r.get(1)?,rowid:r.get(2)?})).map_err(|e|e.to_string())?);
            }
            let account=field(1)?;
            let peer=field(2)?;
            let program=field(4)?;
            let label=format!("{} | {} | Event {id}",account.as_deref().unwrap_or("System"),program.as_deref().or(peer.as_deref()).unwrap_or("Access record"));
            let evidence=json!({"account":account,"peer":peer,"method":field(3)?,"program":program,"target_user":field(5)?,"recorded_utc":field(6)?,"record":field(7)?,"setting":field(8)?,"fingerprint":field(9)?,"assessment":review.reason,"related_records":review.links});
            total+=insert_source_lead(db,rule,&label,evidence,&refs,&ids)?;
            found+=1;
            if found>=MAX_LEADS_PER_RULE{break}
        }
    }
    Ok(total)
}

fn network(db: &Connection, pack: &CorrelationPack) -> Result<usize, String> {
    if !table_exists(db, "mac_network") {
        return Ok(0);
    }
    let mut total = 0;
    for (name,predicate) in [
        ("macos_open_wifi","n.kind='macos_net_join' AND lower(n.security) IN ('open','none')"),
        ("macos_usb_volume","n.kind='macos_net_volume' AND n.transport='USB' COLLATE NOCASE AND n.mount_path GLOB '/Volumes/?*'"),
        ("macos_large_outbound","n.kind='macos_net_usage' AND n.program<>'' AND n.bytes_out>=1073741824"),
    ]{
        let Some(rule)=rule_by_kind(pack,name) else{continue};
        let mut q=db.prepare(&format!("SELECT n.event_id,e.summary,n.ssid,n.security,n.program,n.transport,n.since_utc,n.bytes_out,
            n.disk,n.mount_path,n.volume_uuid,n.serial,n.stamp,n.locator FROM mac_network n JOIN events e ON n.event_id=e.id
            WHERE {predicate} ORDER BY n.event_id")).map_err(|e|e.to_string())?;
        let mut rows=q.query([]).map_err(|e|e.to_string())?;
        let mut found=0;
        while let Some(row)=rows.next().map_err(|e|e.to_string())?{
            let id:i64=row.get(0).map_err(|e|e.to_string())?;
            let Some(review)=crate::mac_network::review(db,id).map_err(|e|e.to_string())? else{continue};
            if name=="macos_open_wifi" && review.links.is_empty(){continue;}
            // Both sections in the same profiler export may describe one volume.
            if name=="macos_usb_volume" && review.links.iter().any(|x|x.event_id<id){continue;}
            let mut ids=vec![id];ids.extend(review.links.iter().map(|l|l.event_id));
            let mut refs=Vec::new();
            for event in &ids{
                refs.push(db.query_row("SELECT source_database,source_table,source_sql_rowid FROM events WHERE id=?",[event],
                |r|Ok(SourceRef{database:r.get(0)?,table:r.get(1)?,rowid:r.get(2)?})).map_err(|e|e.to_string())?);
            }
            let field=|i|row.get::<_,Option<String>>(i).map_err(|e|e.to_string());
            let label=format!("{} | Event {id}",field(1)?.unwrap_or_default());
            let bytes:Option<i64>=row.get(7).map_err(|e|e.to_string())?;
            let evidence=json!({"network":field(2)?,"security":field(3)?,"process":field(4)?,"transport":field(5)?,"counters_since_utc":field(6)?,
                "bytes_out":bytes,"disk":field(8)?,"mount_point":field(9)?,"volume_uuid":field(10)?,"serial":field(11)?,"recorded_utc":field(12)?,
                "source_record":field(13)?,"assessment":review.reason,"related_records":review.links});
            total+=insert_source_lead(db,rule,&label,evidence,&refs,&ids)?;
            found+=1;
            if found>=MAX_LEADS_PER_RULE{break;}
        }
    }
    Ok(total)
}

fn files(db: &Connection, pack: &CorrelationPack) -> Result<usize, String> {
    if !table_exists(db, "mac_files") {
        return Ok(0);
    }
    let mut total = 0;
    for (name,predicate,required) in [
        ("macos_recent_temporary","f.kind IN ('macos_files_application','macos_files_recent') AND
           (f.target GLOB '/private/tmp/*' OR f.target GLOB '/tmp/*' OR f.target GLOB '/var/tmp/*' OR f.target GLOB '/private/var/tmp/*') AND
           (lower(f.target) GLOB '*.app' OR lower(f.target) GLOB '*.command' OR lower(f.target) GLOB '*.sh' OR lower(f.target) GLOB '*.pkg')",None),
        ("macos_recent_trash","f.kind='macos_files_trash' AND f.original<>'' AND f.note IS NULL",Some("Matching recent item")),
        ("macos_download_shortcut","f.kind='macos_files_shortcut' AND f.target<>'' AND
          (lower(f.target) GLOB '*.app' OR lower(f.target) GLOB '*.pkg' OR lower(f.target) GLOB '*.command' OR lower(f.target) GLOB '*.dmg')",Some("Matching download path")),
    ]{
        let Some(rule)=rule_by_kind(pack,name) else{continue};
        let mut q=db.prepare(&format!("SELECT f.event_id,e.summary,f.account,f.target,f.original,f.app,f.stamp,f.basis,f.locator
            FROM mac_files f JOIN events e ON f.event_id=e.id WHERE {predicate} ORDER BY f.event_id")).map_err(|e|e.to_string())?;
        let mut rows=q.query([]).map_err(|e|e.to_string())?;
        let mut found=0;
        while let Some(row)=rows.next().map_err(|e|e.to_string())?{
            let id:i64=row.get(0).map_err(|e|e.to_string())?;
            let Some(review)=crate::mac_files::review(db,id).map_err(|e|e.to_string())? else{continue};
            if required.is_some_and(|role|!review.links.iter().any(|l|l.role==role)){continue;}
            let mut ids=vec![id];ids.extend(review.links.iter().map(|l|l.event_id));
            let mut refs=Vec::new();
            for event in &ids{
                refs.push(db.query_row("SELECT source_database,source_table,source_sql_rowid FROM events WHERE id=?",[event],
                |r|Ok(SourceRef{database:r.get(0)?,table:r.get(1)?,rowid:r.get(2)?})).map_err(|e|e.to_string())?);
            }
            let field=|i|row.get::<_,Option<String>>(i).map_err(|e|e.to_string());
            let label=format!("{} | Event {id}",field(1)?.unwrap_or_default());
            let mut evidence=json!({"account":field(2)?,"path":field(3)?,"original_path":field(4)?,"application":field(5)?,
                "recorded_utc":field(6)?,"time_basis":field(7)?,"source_record":field(8)?,"assessment":review.reason,"related_records":review.links});
            if !review.activity.is_empty() {
                evidence["trash_activity"]=json!(review.activity);
                evidence["evidence_notes"]=json!(review.details.join("\n"));
            }
            total+=insert_source_lead(db,rule,&label,evidence,&refs,&ids)?;
            found+=1;
            if found>=MAX_LEADS_PER_RULE{break;}
        }
    }
    Ok(total)
}

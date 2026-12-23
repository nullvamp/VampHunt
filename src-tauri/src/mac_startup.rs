//! Evidence of a configured target and of a matching process are separate claims.
mod launch;
use crate::mac_recovery::{link, path_key, Review};
pub(crate) use launch::index_launches;
use rusqlite::{params, Connection, OptionalExtension, Result};

fn has(db: &Connection, name: &str) -> Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?)",
        [name],
        |r| r.get(0),
    )
}

pub fn review(db: &Connection, event: i64, kind: &str) -> Result<Option<Review>> {
    let mut out = Review {
        confidence: "Configuration only".into(),
        reason: "A saved setting does not establish a launch.".into(),
        ..Default::default()
    };
    let (scope,program,user):(String,Option<String>,Option<String>)=db.query_row(
        "SELECT m.scope,e.path,e.user FROM macos_index m JOIN events e ON e.id=m.event_id WHERE e.id=?",
        [event],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
    let mut config = None;
    let mut job = None;
    let mut effective_user = user.clone();
    let mut conflict = None;
    if has(db, "mac_startup_index")? {
        let mut q=db.prepare_cached("SELECT label,configuration,disabled,allowed,triggers,run_as,source_path,locator,developer,team_id,uid FROM mac_startup_index WHERE event_id=?")?;
        let mut rows = q.query([event])?;
        if let Some(r) = rows.next()? {
            let label: Option<String> = r.get(0)?;
            config = r.get::<_, Option<String>>(1)?;
            let disabled: Option<bool> = r.get(2)?;
            let allowed: Option<bool> = r.get(3)?;
            let status = match disabled {
                Some(true) => "Disabled",
                Some(false) => "Enabled",
                None => "Unspecified",
            };
            let basis = if kind == "macos_launch_override" {
                "Saved override"
            } else if kind.starts_with("macos_background") {
                "Background task record"
            } else {
                "Saved setting"
            };
            let permission = match allowed {
                Some(true) => " / allowed",
                Some(false) => " / not allowed",
                None => "",
            };
            out.details.push(format!("{basis} · {status}{permission}"));
            for (idx, key) in [
                (4, "Launch conditions"),
                (5, "Runs as"),
                (8, "Developer"),
                (9, "Team ID"),
            ] {
                if let Some(s) = r.get::<_, Option<String>>(idx)?.filter(|s| !s.is_empty()) {
                    out.details.push(format!("{key} · {s}"))
                }
            }
            if kind == "macos_launch_override" {
                let uid: Option<i64> = r.get(10)?;
                out.details.push(uid.map_or_else(
                    || "System domain".into(),
                    |v| format!("User domain · UID {v}"),
                ));
                return Ok(Some(out));
            }
            if matches!(kind, "macos_launch_agent" | "macos_launch_daemon") {
                let daemon = kind == "macos_launch_daemon";
                if config.is_none() {
                    out.details.push("No original job path. Launch attribution requires the Mac folder structure.".into());
                    return Ok(Some(out));
                }
                let uid: Option<i64> = if !daemon {
                    db.query_row("SELECT chosen FROM (SELECT min(uid) AS chosen FROM macos_index WHERE scope=?1 AND kind='macos_account' AND account=?2
                        HAVING count(DISTINCT uid)=1) WHERE (SELECT count(DISTINCT account) FROM macos_index
                        WHERE scope=?1 AND kind='macos_account' AND uid=chosen)=1",
                        params![scope,user],|r|r.get(0)).optional()?
                } else {
                    None
                };
                if daemon {
                    effective_user = r.get(5)?;
                }
                job = Some((daemon, uid, label.clone()));
                if daemon || uid.is_some() {
                    let mut s=db.prepare_cached("SELECT min(event_id),disabled FROM mac_startup_index
                        WHERE scope=?1 AND label=?2 AND kind='macos_launch_override' AND uid IS ?3 GROUP BY disabled ORDER BY disabled")?;
                    let mut changes = s.query(params![scope, label, uid])?;
                    let mut count = 0;
                    while let Some(change) = changes.next()? {
                        count += 1;
                        link(
                            db,
                            &mut out,
                            change.get(0)?,
                            if change.get::<_, bool>(1)? {
                                "Disabling override"
                            } else {
                                "Enabling override"
                            },
                        )?;
                    }
                    if count > 1 {
                        conflict = Some(
                            "The same launch domain has both enabling and disabling overrides.",
                        );
                        out.details
                            .push("Conflicting overrides. The effective state is unknown.".into())
                    }
                }
                if let Some(c) = &config {
                    let related=db.query_row("SELECT min(s.event_id) FROM mac_startup_index s JOIN events e ON s.event_id=e.id
                        WHERE s.scope=?1 AND s.configuration=?2 AND s.program=?3 AND s.kind=?4 AND (?5 IS NULL OR ?5=e.user)
                        HAVING count(*)=1",params![scope,c,program,if daemon{"macos_background_daemon"}else{"macos_background_agent"},user],|r|r.get(0)).optional()?;
                    link(db, &mut out, related, "Matching background task")?;
                    if let Some(other)=db.query_row("SELECT s.event_id FROM mac_startup_index s JOIN events e ON s.event_id=e.id
                        WHERE s.scope=?1 AND s.configuration=?2 AND s.program<>?3 AND s.kind=?4 AND (?5 IS NULL OR ?5=e.user)
                        AND s.program LIKE '/%' AND ?3 LIKE '/%' ORDER BY s.event_id LIMIT 1",
                        params![scope,c,program,if daemon{"macos_background_daemon"}else{"macos_background_agent"},user],|r|r.get(0)).optional()?{
                        conflict=Some("The background task and the job file name different executables for the same configuration.");
                        link(db,&mut out,Some(other),"Different background target")?;
                    }
                }
            }
        }
    }
    if let Some(c) = config.as_deref().and_then(path_key) {
        if has(db, "mac_observations")? {
            let journal:Option<i64>=db.query_row("SELECT min(event_id) FROM mac_observations WHERE scope=? AND path=? AND kind='journal' AND (mask & 27)<>0",
                params![scope,c],|r|r.get(0))?;
            link(db, &mut out, journal, "Configuration path in FSEvents")?;
        }
    }
    if let Some(path) = program
        .as_deref()
        .filter(|p| p.starts_with('/') && path_key(p).is_some())
    {
        // A common interpreter may be used by many unrelated jobs.
        if !matches!(
            path.rsplit('/').next(),
            Some(
                "sh" | "zsh"
                    | "bash"
                    | "dash"
                    | "env"
                    | "osascript"
                    | "open"
                    | "perl"
                    | "python"
                    | "python3"
                    | "ruby"
                    | "node"
                    | "launchctl"
                    | "java"
                    | "xpcproxy"
            )
        ) {
            if let Some((daemon, uid, Some(label))) = &job {
                let duplicate=db.query_row("SELECT s.event_id FROM mac_startup_index s JOIN events e ON s.event_id=e.id
                    WHERE s.scope=?1 AND s.kind=?2 AND s.label=?3 AND (s.program IS NOT ?4 OR s.configuration IS NOT ?5)
                    AND (e.user IS NULL OR ?6 IS NULL OR e.user=?6) AND s.event_id<>?7 LIMIT 1",
                    params![scope,kind,label,path,config,user,event],|r|r.get(0)).optional()?;
                if duplicate.is_some() {
                    conflict = Some(
                        "More than one job file can supply this label in the same launch domain.",
                    );
                    link(db, &mut out, duplicate, "Other job definition")?;
                } else {
                    let target = launch::Job {
                        scope: &scope,
                        label,
                        daemon: *daemon,
                        uid: *uid,
                        account: effective_user.as_deref(),
                        program: path,
                    };
                    if target.check(db, &mut out)? {
                        if let Some(issue) = conflict {
                            out.details.push(out.reason.clone());
                            out.confidence = "Conflicting evidence".into();
                            out.reason = issue.into()
                        }
                        return Ok(Some(out));
                    }
                }
            }
            let process=db.query_row("SELECT e.id FROM events e CROSS JOIN macos_index m
                WHERE e.process=?1 AND e.artifact_type='macos_unified' AND m.event_id=e.id AND m.scope=?2
                AND (?3 IS NULL OR e.user=?3) ORDER BY e.id LIMIT 1",
                params![path,scope,effective_user],|r|r.get(0)).optional()?;
            if process.is_some() {
                out.confidence = "Corroborated".into();
                out.reason="A process log matches the configured executable in this collection. It does not identify the job that started it.".into();
                link(db, &mut out, process, "Process in Unified Logs")?;
            }
        }
    }
    if let Some(issue) = conflict {
        out.confidence = "Conflicting evidence".into();
        out.reason = issue.into();
    }
    Ok(Some(out))
}

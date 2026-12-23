//! Compute links from the current case, so new sources can invalidate earlier
//! candidates without modifying any original parser database.
use crate::mac_recovery::{link, Review};
use rusqlite::{params, Connection, OptionalExtension, Result};
fn has(db: &Connection, table: &str) -> Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?)",
        [table],
        |r| r.get(0),
    )
}
struct Check<'a> {
    db: &'a Connection,
    id: i64,
    out: Review,
}
impl Check<'_> {
    fn add(&mut self, id: Option<i64>, role: &str) -> Result<()> {
        let Some(id) = id else { return Ok(()) };
        if id == self.id
            || self.out.links.iter().any(|x| x.event_id == id)
            || self.out.links.len() >= 24
        {
            return Ok(());
        }
        link(self.db, &mut self.out, Some(id), role)?;
        // A browser URL can contain private parameters. Only the relevant path,
        // account and time are needed when showing a cross-reference.
        if let Some(item) = self.out.links.last_mut() {
            item.summary = self.db.query_row(
                "SELECT coalesce(timestamp_utc,'Time unknown')||' - '||
 CASE WHEN source_table='macos_web' THEN coalesce(path,event_type)
 WHEN source_table='macos_activity' THEN coalesce(process,event_type)
 ELSE substr(summary,1,320) END || coalesce(' - '||user,'') FROM events WHERE id=?",
                [id],
                |r| r.get(0),
            )?;
        }
        Ok(())
    }
    fn one(&mut self, sql: &str, args: impl rusqlite::Params, role: &str) -> Result<Option<i64>> {
        let mut stmt = self.db.prepare_cached(sql)?;
        let mut rows = stmt.query(args)?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let id = row.get::<_, i64>(0)?;
        if rows.next()?.is_some() {
            self.out.details.push(format!(
                "Several records fit the {}. No single record was selected.",
                role.to_lowercase()
            ));
            return Ok(None);
        }
        self.add(Some(id), role)?;
        Ok(Some(id))
    }
    fn receipt(&mut self, id: i64) -> Result<Option<i64>> {
        let receipt=self.one("SELECT b.event_id FROM mac_apps a JOIN mac_apps b ON b.scope=a.scope AND b.package=a.package
   WHERE a.event_id=? AND b.kind='macos_app_receipt'
   AND (a.kind='macos_app_member' OR abs(julianday(replace(a.stamp,' UTC',''))-julianday(replace(b.stamp,' UTC','')))<=1.0/24)
   LIMIT 2",[id],"Package receipt")?;
        if let Some(r) = receipt {
            self.history(r)?
        }
        Ok(receipt)
    }
    fn history(&mut self, id: i64) -> Result<()> {
        self.one("SELECT b.event_id FROM mac_apps a JOIN mac_app_packages p ON p.scope=a.scope AND p.package=a.package
 JOIN mac_apps b ON b.event_id=p.event_id WHERE a.event_id=? AND
 abs(julianday(replace(a.stamp,' UTC',''))-julianday(replace(b.stamp,' UTC','')))<=1.0/24 LIMIT 2",[id],"Install history")?;
        Ok(())
    }
    fn installer(&mut self, id: i64) -> Result<()> {
        let log=self.one("SELECT b.event_id FROM mac_apps a JOIN mac_apps b ON b.scope=a.scope AND b.package=a.package
 WHERE a.event_id=? AND b.kind='macos_app_installer' AND b.state='Writing receipt' AND
 abs(julianday(replace(a.stamp,' UTC',''))-julianday(replace(b.stamp,' UTC','')))<=600.0/86400 LIMIT 2",[id],"Installer receipt log")?;
        if let Some(log) = log {
            self.session(log)?
        }
        Ok(())
    }
    fn session(&mut self, log: i64) -> Result<()> {
        let peers = |predicate: &str| {
            format!(
                "SELECT b.event_id FROM mac_apps a JOIN mac_apps b
 ON b.session=a.session AND b.scope=a.scope AND b.filename=a.filename
 WHERE a.event_id=? AND {predicate} AND
 abs(julianday(replace(a.stamp,' UTC',''))-julianday(replace(b.stamp,' UTC','')))<=1.0/24 LIMIT 2"
            )
        };
        self.one(
            &peers("b.state IN ('Succeeded','Failed')"),
            [log],
            "Installer result",
        )?;
        let file = self.one(
            &peers("b.state='Extracting' AND b.path IS NOT NULL"),
            [log],
            "Package extraction",
        )?;
        if let Some(file) = file {
            if has(self.db, "mac_web_index")? {
                let download=self.one("SELECT w.event_id FROM mac_apps a JOIN mac_web_index w ON a.scope=w.scope AND w.target=a.path
 WHERE a.event_id=? AND w.kind='macos_web_download' AND w.ended IS NOT NULL
 AND (w.state=1 OR w.browser='Safari') AND w.account<>'' AND
 (substr(a.path,1,7)<>'/Users/' OR substr(a.path,1,length(w.account)+8)='/Users/'||w.account||'/')
 AND julianday(replace(a.stamp,' UTC',''))-julianday(replace(w.ended,' UTC','')) BETWEEN 0 AND 1
 LIMIT 2",[file],"Earlier download at the package path")?;
                if let Some(download) = download {
                    if let Some(web) =
                        crate::mac_web::review(self.db, download, "macos_web_download")?
                    {
                        for l in web.links.iter().filter(|l| l.role == "Quarantine record") {
                            self.add(Some(l.event_id), "Quarantine record")?
                        }
                    }
                }
            }
        }
        Ok(())
    }
    fn executable(&mut self, scope: &str, path: &str, account: Option<&str>) -> Result<()> {
        if !path.starts_with('/')
            || path[1..].split('/').any(|v| matches!(v, "" | "." | ".."))
            || path.contains("<private>")
            || path.strip_prefix("/Users/").is_some_and(|tail| {
                account.is_some_and(|user| {
                    !tail
                        .split('/')
                        .next()
                        .is_some_and(|home| home == user || home == "Shared")
                })
            })
        {
            return Ok(());
        }
        let member = self.one(
            "SELECT event_id FROM mac_apps WHERE scope=?1 AND path=?2 AND kind='macos_app_member'
 AND state='File' AND package IS NOT NULL LIMIT 2",
            params![scope, path],
            "File listed by package",
        )?;
        let receipt = if let Some(id) = member {
            self.receipt(id)?
        } else {
            None
        };
        if let Some(id) = receipt {
            self.installer(id)?
        }
        // Use a process that logged at this path, never the bundle name alone.
        let process = self
            .db
            .query_row(
                "SELECT e.id FROM events e INDEXED BY idx_events_process CROSS JOIN macos_index m
 WHERE e.process=?1 AND e.artifact_type='macos_unified' AND m.event_id=e.id AND m.scope=?2
 AND (?3 IS NULL OR e.user=?3) AND e.timestamp_utc IS NOT NULL
 AND (?4 IS NULL OR e.timestamp_utc>=(SELECT stamp FROM mac_apps WHERE event_id=?4))
 ORDER BY e.timestamp_utc,e.id LIMIT 1",
                params![path, scope, account, receipt],
                |r| r.get(0),
            )
            .optional()?;
        self.add(process, "Process at the executable path")?;
        if process.is_some() {
            self.out.details.push("A process logged at this exact path. The log time may be later than launch. The file at this path may have changed.".into());
        }
        if has(self.db, "mac_startup_index")? {
            self.one("SELECT a.event_id FROM mac_startup_index a JOIN events e ON e.id=a.event_id WHERE a.scope=?1 AND a.program=?2
 AND (?3 IS NULL OR e.user=?3 OR (e.user IS NULL AND a.uid IS NULL AND a.run_as IS NULL AND a.kind='macos_launch_daemon')) LIMIT 2",params![scope,path,account],"Configured startup target")?;
        }
        self.one("SELECT event_id FROM mac_apps WHERE scope=?1 AND path=?2 AND kind='macos_app_xprotect_behavior' LIMIT 2",params![scope,path],"XProtect behavior record")?;
        Ok(())
    }
}
pub fn review(db: &Connection, id: i64) -> Result<Option<Review>> {
    if !has(db, "mac_apps")? {
        return Ok(None);
    }
    let mut stmt=db.prepare_cached("SELECT scope,kind,account,bundle,path,stamp,state,target,code,package FROM mac_apps WHERE event_id=?")?;
    let mut rows = stmt.query([id])?;
    let Some(r) = rows.next()? else {
        return Ok(None);
    };
    let get = |i| r.get::<_, Option<String>>(i);
    let scope = r.get::<_, String>(0)?;
    let kind = r.get::<_, String>(1)?;
    let account = get(2)?;
    let bundle = get(3)?;
    let path = get(4)?;
    let mut check=Check{db,id,out:Review{
 confidence:"Recorded".into(),
 reason:match kind.as_str(){
 "macos_app_install"=>"The installation history lists this item. A single entry can cover multiple packages.",
 "macos_app_receipt"=>"The receipt records a package installation. Listed files may have changed or been removed.",
 "macos_app_member"=>"This file was listed in the package. The list cannot establish that the file still exists or ran.",
 "macos_app_bundle"=>"Info.plist declares the bundle identifier and executable. The file alone does not establish execution.",
 "macos_app_installer"=>"This is an installer log entry. Only an explicit result establishes success or failure.",
 "macos_app_permission"=>"The privacy database records a permission decision. Its timestamp is the last record change. It cannot show actual access or who made the decision.",
 "macos_app_reject"=>"Gatekeeper recorded a rejection. This file retains only the last recorded rejection.",
 "macos_app_scan"|"macos_app_assessment"=>"A Gatekeeper scan was recorded. The numeric result alone cannot establish approval or execution.",
 "macos_app_provenance"=>"This policy record associates the item with its recorded provenance. Check for a process at the executable path.",
 "macos_app_xprotect_signature"=>"An XProtect diagnostic named a signature. Check the reported action before concluding that removal succeeded.",
 "macos_app_xprotect_behavior"=>"XProtect recorded a behavior rule. A behavior event alone cannot establish infection or removal.",
 "macos_app_remediator"=>"XProtect Remediator reported the displayed status for one scan. A clean scan applies only to that check.",
 _=>return Ok(None),
 }.into(),..Default::default()}};
    if get(5)?.is_none()
        && matches!(
            kind.as_str(),
            "macos_app_xprotect_behavior" | "macos_app_xprotect_signature" | "macos_app_installer"
        )
    {
        check.out.details.push("The source lacks a complete date with a reliable UTC offset. Review the original time.".into());
    }
    if let Some(code) = r.get::<_, Option<i64>>(8)? {
        check
            .out
            .details
            .push(format!("Recorded numeric value {code}."))
    }
    match kind.as_str() {
        "macos_app_install" => {
            let mut q=db.prepare("SELECT DISTINCT b.event_id FROM mac_apps a JOIN mac_app_packages p ON p.event_id=a.event_id
 JOIN mac_apps b ON b.package=p.package AND b.scope=a.scope AND b.kind='macos_app_receipt'
 WHERE a.event_id=? AND abs(julianday(replace(a.stamp,' UTC',''))-julianday(replace(b.stamp,' UTC','')))<=1.0/24
 GROUP BY p.package HAVING count(*)=1 ORDER BY b.event_id LIMIT 12")?;
            let receipts = q
                .query_map([id], |r| r.get::<_, i64>(0))?
                .collect::<Result<Vec<_>>>()?;
            for rid in receipts {
                check.add(Some(rid), "Package receipt")?;
                check.installer(rid)?
            }
        }
        "macos_app_receipt" => {
            check.history(id)?;
            check.installer(id)?;
            let n:i64=db.query_row("SELECT count(*) FROM mac_apps a JOIN mac_apps b ON a.scope=b.scope AND a.package=b.package WHERE a.event_id=? AND b.kind='macos_app_member'",[id],|r|r.get(0))?;
            check.out.details.push(format!(
                "File list entries for this package ID in the collection · {n}."
            ));
        }
        "macos_app_installer" => {
            if get(9)?.is_some() {
                check.receipt(id)?;
            }
            check.session(id)?;
        }
        _ => {}
    }
    let mut exe = if kind == "macos_app_bundle" {
        get(7)?
    } else if matches!(
        kind.as_str(),
        "macos_app_permission" | "macos_app_member" | "macos_app_xprotect_behavior"
    ) {
        path.clone()
    } else {
        None
    };
    if let Some(bundle) = bundle.as_deref().filter(|b| !b.is_empty()) {
        let app=check.one("SELECT event_id FROM mac_apps WHERE scope=?1 AND bundle=?2 AND kind='macos_app_bundle' AND (account IS NULL OR account=?3) LIMIT 2",params![scope,bundle,account],"Application bundle")?;
        if let Some(app) = app {
            let (main, app_path): (Option<String>, Option<String>) = db.query_row(
                "SELECT target,path FROM mac_apps WHERE event_id=?",
                [app],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if kind == "macos_app_provenance" && path.is_some() && path != app_path {
                check.out.links.retain(|v| v.event_id != app);
                check.out.confidence = "Conflicting".into();
                check.out.details.push("The policy path disagrees with the collected bundle path. No executable was selected.".into());
            } else {
                exe = main;
                check.one("SELECT event_id FROM mac_apps WHERE scope=?1 AND path=?2 AND kind='macos_app_scan' LIMIT 2",params![scope,app_path],"Gatekeeper scan at the bundle path")?;
                check.one("SELECT event_id FROM mac_apps WHERE scope=?1 AND bundle=?2 AND path=?3 AND kind='macos_app_provenance' LIMIT 2",params![scope,bundle,app_path],"Gatekeeper provenance")?;
            }
        }
        if kind != "macos_app_provenance" || check.out.confidence != "Conflicting" {
            check.one("SELECT event_id FROM mac_apps WHERE scope=?1 AND bundle=?2 AND kind='macos_app_assessment' LIMIT 2",params![scope,bundle],"Assessment for this bundle ID")?;
        }
    }
    if let Some(exe) = exe {
        check.executable(&scope, &exe, account.as_deref())?
    }
    Ok(Some(check.out))
}

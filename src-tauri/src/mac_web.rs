//! Review evidence from independent databases without guessing from basenames,
//! an "opened" flag, bundle identifiers or a matching origin page.
use crate::mac_recovery::{link, Review};
use rusqlite::{params, Connection, OptionalExtension, Result};

fn candidates(db: &Connection, id: i64) -> Result<Vec<i64>> {
    let mut q=db.prepare("SELECT DISTINCT b.event_id FROM mac_web_urls a CROSS JOIN mac_web_urls b
    WHERE a.event_id=?1 AND b.scope=a.scope AND b.account=a.account AND b.url=a.url
    AND b.kind=CASE a.kind WHEN 'macos_web_download' THEN 'macos_web_quarantine' ELSE 'macos_web_download' END
    AND b.stamp BETWEEN a.stamp-300.0/86400 AND a.stamp+300.0/86400 LIMIT 2")?;
    let rows = q.query_map([id], |r| r.get(0))?;
    rows.collect()
}

fn related_process(db: &Connection, id: i64) -> Result<Option<i64>> {
    let (scope,account,path,start,end,state,browser)=db.query_row(
    "SELECT scope,account,target,started,ended,state,browser FROM mac_web_index WHERE event_id=?1",[id],
    |r|Ok((r.get::<_,String>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,Option<String>>(2)?,
      r.get::<_,Option<String>>(3)?,r.get::<_,Option<String>>(4)?,r.get::<_,Option<i64>>(5)?,r.get::<_,String>(6)?)))?;
    let (Some(account), Some(path), Some(end)) = (account, path, end) else {
        return Ok(None);
    };
    if !path.starts_with('/')
        || path[1..].split('/').any(|s| matches!(s, "" | "." | ".."))
        || start.as_ref().is_some_and(|s| s > &end)
        || (browser != "Safari" && state != Some(1))
    {
        return Ok(None);
    }
    let bundle = path.to_ascii_lowercase().ends_with(".app");
    let prefix = if bundle {
        format!("{path}/Contents/MacOS/")
    } else {
        path
    };
    let filter = if bundle {
        "e.process>=?1 AND e.process<?1||char(1114111) AND substr(e.process,1,length(?1))=?1
     AND length(e.process)>length(?1) AND instr(substr(e.process,length(?1)+1),'/')=0
     AND substr(e.process,length(?1)+1) NOT IN ('.','..')"
    } else {
        "e.process=?1"
    };
    // Only use a recorded finish. A repeat download to the same path makes
    // attribution ambiguous, even if the two rows came from different browsers.
    db.query_row(&format!("SELECT e.id FROM events e INDEXED BY idx_events_process CROSS JOIN macos_index m
    WHERE {filter} AND e.artifact_type='macos_unified' AND m.event_id=e.id AND m.scope=?2
    AND e.user=?3 AND e.timestamp_utc>=?4 AND julianday(replace(e.timestamp_utc,' UTC',''))<
      julianday(replace(?4,' UTC',''))+1
    AND NOT EXISTS (SELECT 1 FROM mac_web_index w JOIN mac_web_index d ON d.event_id=?5
      WHERE w.scope=?2 AND w.account=?3 AND w.target=d.target AND w.kind='macos_web_download' AND w.event_id<>d.event_id
      AND (coalesce(w.started,w.ended) IS NULL OR coalesce(w.started,w.ended) BETWEEN coalesce(d.started,?4) AND e.timestamp_utc OR w.ended BETWEEN ?4 AND e.timestamp_utc))
    ORDER BY e.timestamp_utc,e.id LIMIT 1"),params![prefix,scope,account,end,id],|r|r.get(0)).optional()
}

pub(crate) fn review(db: &Connection, event: i64, kind: &str) -> Result<Option<Review>> {
    let mut out = Review {
        confidence: "Recorded".into(),
        ..Default::default()
    };
    let download = kind == "macos_web_download";
    if kind.starts_with("macos_web_app_") {
        out.reason="KnowledgeC records app activity. It can include synced devices. Check the device ID before attributing activity to this Mac.".into();
    } else if download || kind == "macos_web_quarantine" {
        let matches = candidates(db, event)?;
        if matches.len() == 1 && candidates(db, matches[0])? == [event] {
            out.confidence = "Corroborated".into();
            out.reason="One download and one quarantine record share an exact URL, account and collection within five minutes of the recorded start or finish.".into();
            link(
                db,
                &mut out,
                Some(matches[0]),
                if download {
                    "Quarantine record"
                } else {
                    "Browser download"
                },
            )?;
            // Keep URL parameters and credentials out of exported review notes.
            if let Some(link) = out.links.last_mut() {
                link.summary = db.query_row(
                    "SELECT coalesce(e.timestamp_utc,'Time unknown')||' - '||
                    coalesce(w.browser,w.agent,'Unknown app')||' - '||coalesce(w.target,w.locator)
                    FROM mac_web_index w JOIN events e ON e.id=w.event_id WHERE w.event_id=?",
                    [link.event_id],
                    |r| r.get(0),
                )?;
            }
        } else if matches.is_empty() {
            out.reason="No unique matching record from the other source was found for this account and collection.".into();
        } else {
            out.confidence = "Ambiguous".into();
            out.reason="Several downloads or quarantine entries fit this URL and time window. No pair was selected.".into();
        }
        if download {
            let basis:String=db.query_row("SELECT CASE WHEN started IS NOT NULL THEN 'The timeline uses the download start.' WHEN ended IS NOT NULL THEN 'The timeline uses the finish because the start is unknown.' ELSE 'Only the destination annotation can supply a time here.' END FROM mac_web_index WHERE event_id=?1",[event],|r|r.get(0))?;
            out.details.push(format!(
                "{basis} A browser open flag does not establish execution."
            ));
            if db.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='mac_observations')",
                [],
                |r| r.get::<_, bool>(0),
            )? {
                let target: Option<String> = db.query_row(
                    "SELECT target FROM mac_web_index WHERE event_id=?",
                    [event],
                    |r| r.get(0),
                )?;
                if let Some(key) = target.as_deref().and_then(crate::mac_recovery::path_key) {
                    let file:Option<i64>=db.query_row("SELECT min(o.event_id) FROM mac_observations o JOIN mac_web_index d
                     ON d.scope=o.scope WHERE d.event_id=?1 AND o.path=?2 AND o.kind='journal' AND d.account<>'' HAVING count(*)=1",params![event,key],|r|r.get(0)).optional()?;
                    link(db, &mut out, file, "Exact path in FSEvents")?;
                    if file.is_some() {
                        out.details.push("FSEvents records a change at this path. Its time and actor are unknown.".into());
                    }
                }
            }
            if let Some(id) = related_process(db, event)? {
                link(db, &mut out, Some(id), "Process at the download path")?;
                out.details.push("Unified Logs recorded a process at this path for the same account within 24 hours of completion. Path reuse is possible. File identity is unverified.".into());
            }
        } else {
            out.details.push("Quarantine records describe the origin of a file. They cannot establish execution.".into());
        }
    } else if kind == "macos_web_visit" {
        out.reason="History records a visit. It may have been redirected or synced. Check the source fields before attributing it to a user.".into();
    } else {
        return Ok(None);
    }
    crate::normalize::browser::enhance(db, event, &mut out)?;
    Ok(Some(out))
}

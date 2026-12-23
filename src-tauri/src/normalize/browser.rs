//! Index comparison keys separately from source rows. The same profile can
//! occur in several snapshots. Preserve all sources and group exact copies.
use crate::mac_recovery::{link, Review};
use rusqlite::{params, Connection, OptionalExtension, Result};
use sha2::{Digest, Sha256};

pub(crate) fn index(db: &Connection, source: &str, mac: bool, context: bool) -> Result<()> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS web_sources(
    id INTEGER PRIMARY KEY,source TEXT UNIQUE,scope TEXT,account TEXT,group_root TEXT,snapshot TEXT,profile TEXT);
    CREATE INDEX IF NOT EXISTS web_compare ON web_sources(group_root,profile,account,snapshot);
    CREATE INDEX IF NOT EXISTS web_same_mac ON web_sources(scope,account);
    CREATE TABLE IF NOT EXISTS web_activity(event_id INTEGER PRIMARY KEY,source_id INTEGER,kind TEXT,origin TEXT,device TEXT,domain TEXT,stamp TEXT,identity BLOB,confidence TEXT);
    CREATE INDEX IF NOT EXISTS web_copy ON web_activity(source_id,identity) WHERE identity IS NOT NULL;
    CREATE INDEX IF NOT EXISTS web_near ON web_activity(source_id,domain,stamp);
    CREATE INDEX IF NOT EXISTS web_device ON web_activity(device,kind,source_id);
    CREATE INDEX IF NOT EXISTS web_kind ON web_activity(kind,event_id);
    CREATE TABLE IF NOT EXISTS web_locations(event_id INTEGER PRIMARY KEY,locator TEXT);
    CREATE TABLE IF NOT EXISTS web_warnings(source_id INTEGER,path TEXT,detail TEXT,UNIQUE(source_id,path,detail));")?;
    db.execute(
        "INSERT OR IGNORE INTO web_sources(source,scope,account,group_root,snapshot,profile)
    SELECT ?1,scope,account,group_root,snapshot,relative_path FROM source.browser_capture",
        [source],
    )?;
    let sid: i64 = db.query_row("SELECT id FROM web_sources WHERE source=?", [source], |r| {
        r.get(0)
    })?;
    if context {
        db.execute("INSERT OR IGNORE INTO web_warnings SELECT ?1,source_path,detail FROM source.browser_issues",[sid])?;
        db.execute("INSERT OR REPLACE INTO web_activity
    SELECT e.id,?1,c.kind,c.origin,lower(nullif(c.device_id,'')),c.domain,c.time_utc,NULL,c.confidence
    FROM events e JOIN source.browser_context c ON e.source_sql_rowid=c.rowid WHERE e.source_database=?2 AND e.source_table='browser_context'",
    params![sid,source])?;
        db.execute("INSERT OR REPLACE INTO web_locations
    SELECT e.id,c.source_locator FROM events e JOIN source.browser_context c ON e.source_sql_rowid=c.rowid
    WHERE e.source_database=?1 AND e.source_table='browser_context' AND c.kind IN
    ('browser_recovered_visit','browser_recovered_download','browser_fragment','browser_tombstone')",[source])?;
        db.execute("INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,event_count)
    SELECT 'browser source',(SELECT scope||' / '||relative_path FROM source.browser_capture),'activity',replace(kind,'_',' '),confidence,count(*)
    FROM source.browser_context GROUP BY 4,5",[])?;
    }
    let sql = if mac {
        "SELECT e.id,w.kind,e.timestamp_utc,w.url,w.device_id,w.visit_source,w.source_locator,w.target_path,w.referrer
   FROM events e JOIN source.macos_web w ON e.source_sql_rowid=w.rowid WHERE e.source_database=?1 AND e.source_table='macos_web'"
    } else if db
        .prepare("SELECT originator_guid FROM source.browser_visits")
        .is_ok()
    {
        "SELECT e.id,'browser_visit',e.timestamp_utc,w.url,w.originator_guid,w.visit_source,w.visit_id,NULL,NULL
    FROM events e JOIN source.browser_visits w ON e.source_sql_rowid=w.rowid WHERE e.source_database=?1 AND e.source_table='browser_visits'
   UNION ALL SELECT e.id,'download_record',e.timestamp_utc,w.final_url,NULL,NULL,w.download_id,w.target_path,w.referrer
    FROM events e JOIN source.browser_downloads w ON e.source_sql_rowid=w.rowid WHERE e.source_database=?1 AND e.source_table='browser_downloads'"
    } else {
        return Ok(());
    };
    let mut q = db.prepare(sql)?;
    let mut rows = q.query([source])?;
    let mut save =
        db.prepare("INSERT OR REPLACE INTO web_activity VALUES(?,?,?,?,?,?,?,?,'Recorded')")?;
    while let Some(r) = rows.next()? {
        let kind: String = r.get(1)?;
        let stamp: Option<String> = r.get(2)?;
        let url: Option<String> = r.get(3)?;
        let device = r
            .get::<_, String>(4)
            .ok()
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());
        let visit = kind.ends_with("_visit");
        let origin = if visit && (device.is_some() || r.get::<_, i64>(5).ok() == Some(0)) {
            "Synced"
        } else {
            "Unresolved"
        };
        let target: Option<String> = r.get(7)?;
        let domain = url
            .as_deref()
            .and_then(site)
            .or_else(|| r.get::<_, String>(8).ok().as_deref().and_then(site));
        let identity = if stamp.is_some()
            && (visit || kind.ends_with("_download") || kind == "download_record")
            && (target.is_some() || url.is_some())
        {
            let locator = r
                .get::<_, String>(6)
                .unwrap_or_else(|_| r.get::<_, i64>(6).unwrap_or_default().to_string());
            let mut digest = Sha256::new();
            for v in [
                &kind,
                &locator,
                stamp.as_deref().unwrap_or_default(),
                url.as_deref().unwrap_or_default(),
                target.as_deref().unwrap_or_default(),
                device.as_deref().unwrap_or_default(),
                origin,
            ] {
                digest.update((v.len() as u64).to_be_bytes());
                digest.update(v.as_bytes());
            }
            Some(digest.finalize().to_vec())
        } else {
            None
        };
        save.execute(params![
            r.get::<_, i64>(0)?,
            sid,
            kind,
            origin,
            device,
            domain,
            stamp,
            identity
        ])?;
    }
    Ok(())
}

fn site(url: &str) -> Option<String> {
    let (scheme, tail) = url.split_once("://")?;
    if !matches!(scheme, "https" | "http") {
        return None;
    }
    let d = tail
        .split(['/', '?', '#'])
        .next()?
        .rsplit('@')
        .next()?
        .split(':')
        .next()?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    (d.len() <= 253
        && !d.is_empty()
        && d.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c)))
    .then_some(d)
}
fn exists(db: &Connection) -> Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='web_activity')",
        [],
        |r| r.get(0),
    )
}

fn device_origin(db: &Connection, id: i64, origin: &str) -> Result<String> {
    let (lo,hi):(Option<String>,Option<String>)=db.query_row("SELECT min(b.origin),max(b.origin) FROM web_activity a JOIN web_sources s ON s.id=a.source_id
 JOIN web_activity b ON b.device=a.device AND b.kind='biome_device' AND b.origin IN ('Local','Synced')
 JOIN web_sources t ON t.id=b.source_id AND t.scope=s.scope AND t.account=s.account
 WHERE a.event_id=?1 AND (a.kind LIKE 'biome_%' OR a.kind LIKE 'macos_web_app_%')",[id],|r|Ok((r.get(0)?,r.get(1)?)))?;
    Ok(match lo {
        Some(v) if Some(&v) != hi.as_ref() || (origin != "Unresolved" && origin != v) => {
            "Conflicting".into()
        }
        Some(v) => v,
        None => origin.into(),
    })
}
pub(crate) fn review(db: &Connection, id: i64) -> Result<Option<Review>> {
    let mut out = Review::default();
    if !enhance(db, id, &mut out)? {
        return Ok(None);
    }
    Ok(Some(out))
}

pub(crate) fn enhance(db: &Connection, id: i64, out: &mut Review) -> Result<bool> {
    if !exists(db)? {
        return Ok(false);
    }
    let Some((kind,origin,domain,stamp,snap,identity,status))=db.query_row(
 "SELECT a.kind,a.origin,a.domain,a.stamp,s.snapshot,a.identity IS NOT NULL,a.confidence FROM web_activity a JOIN web_sources s ON a.source_id=s.id WHERE a.event_id=?1",[id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,Option<String>>(3)?,r.get::<_,Option<String>>(4)?,r.get::<_,bool>(5)?,r.get::<_,String>(6)?))).optional()? else{return Ok(false)};
    let origin = device_origin(db, id, &origin)?;
    if out.confidence.is_empty() {
        out.confidence = status
    }
    if out.reason.is_empty() {
        out.reason=match kind.as_str(){
     "browser_recovered_visit"|"browser_recovered_download"=>"An earlier SQLite view contains this record. Its absence from current history cannot establish why it disappeared.",
     "browser_fragment"=>"A domain survives in unused database space. The visit time and cause are unknown.",
     "browser_tombstone"=>"Safari recorded a removal marker. Its range describes affected history.",
     "biome_device"=>"The device identifier comes from the Biome sync database.",
     "biome_app_focus"|"biome_web_usage"=>"Biome recorded app or site activity. Check the originating device.",
     "browser_visit"=>"Browser history may include synced or redirected visits.",
     "download_record"=>"The browser recorded a download. Check its state and destination.",
     _=>"A saved site reference can come from background activity. It cannot establish private browsing."
   }.into();
    }
    if origin == "Conflicting" {
        out.confidence = origin.clone();
        out.details
            .push("Device records disagree. This event is excluded from local matches.".into());
    } else if origin != "Unresolved" {
        out.details.push(format!("Device origin is {origin}."));
    } else if kind.starts_with("biome_") || kind.starts_with("macos_web_app_") {
        out.details
            .push("The source device could not be resolved.".into())
    }
    if let Some(ref snapshot) = snap {
        out.details
            .push(format!("Collected from snapshot {snapshot}."));
    }
    if identity {
        let mut q=db.prepare("SELECT b.event_id,t.snapshot FROM web_activity a JOIN web_sources s ON s.id=a.source_id
    JOIN web_sources t ON t.group_root=s.group_root AND t.profile=s.profile AND t.account=s.account
    JOIN web_activity b ON b.source_id=t.id AND b.identity=a.identity
    WHERE a.event_id=?1 AND b.event_id<>a.event_id AND s.snapshot IS NOT t.snapshot ORDER BY t.snapshot,b.event_id LIMIT 10")?;
        let mut rows = q.query([id])?;
        let mut current = false;
        while let Some(row) = rows.next()? {
            let peer: Option<String> = row.get(1)?;
            current |= peer.is_none();
            let label = peer.map_or("Matching current record".to_string(), |s| {
                format!("Matching copy in {s}")
            });
            safe_link(db, out, row.get(0)?, &label)?;
        }
        if snap.is_some() && !current {
            let compared:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM web_activity a JOIN web_sources s ON s.id=a.source_id JOIN web_sources t ON
       t.group_root=s.group_root AND t.profile=s.profile AND t.account=s.account WHERE a.event_id=? AND t.snapshot IS NULL)",[id],|r|r.get(0))?;
            if compared {
                out.details.push("Only found in collected snapshots. This difference does not establish deletion.".into())
            }
        }
    }
    if let (Some(domain), Some(stamp)) = (domain, stamp) {
        if matches!(
            kind.as_str(),
            "macos_web_download" | "macos_web_quarantine" | "download_record"
        ) {
            nearby(db, id, out, &domain, &stamp)?;
        }
    }
    Ok(true)
}
fn safe_link(db: &Connection, out: &mut Review, id: i64, role: &str) -> Result<()> {
    link(db, out, Some(id), role)?;
    if let Some(item) = out.links.last_mut() {
        item.summary=db.query_row("SELECT coalesce(stamp,'Time unknown')||' - '||replace(kind,'_',' ')||coalesce(' - '||domain,'') FROM web_activity WHERE event_id=?",[id],|r|r.get(0))?;
    }
    Ok(())
}

// A matching host can corroborate a site reference, never a URL path or
// private mode. Avoid joining remote or ambiguous device activity.
fn nearby(db: &Connection, id: i64, out: &mut Review, domain: &str, stamp: &str) -> Result<()> {
    const MAX_CANDIDATES: usize = 64;
    let mut q=db.prepare("SELECT b.event_id,b.kind,b.origin FROM web_activity a JOIN web_sources s ON s.id=a.source_id
    JOIN web_sources t ON t.scope=s.scope AND t.account=s.account JOIN web_activity b ON b.source_id=t.id
    WHERE a.event_id=?1 AND b.domain=?2 AND b.stamp BETWEEN strftime('%Y-%m-%d %H:%M:%S',replace(?3,' UTC',''),'-301 seconds')
    AND strftime('%Y-%m-%d %H:%M:%S',replace(?3,' UTC',''),'+301 seconds')
    AND abs(julianday(replace(b.stamp,' UTC',''))-julianday(replace(?3,' UTC','')))<=300.0/86400
    AND b.kind IN ('biome_web_usage','browser_cookie','browser_cache')
    AND b.confidence='Recorded' AND b.origin<>'Synced' LIMIT ?4")?;
    let mut rows = q.query(params![id, domain, stamp, MAX_CANDIDATES + 1])?;
    let mut ids = std::collections::BTreeMap::<String, Vec<i64>>::new();
    let mut candidates = 0;
    while let Some(row) = rows.next()? {
        candidates += 1;
        if candidates > MAX_CANDIDATES {
            // The next unexamined row could invalidate a seemingly unique match.
            ids.clear();
            out.details.push(
                "Too many nearby site records to identify a unique cookie, cache or Biome match."
                    .into(),
            );
            break;
        }
        let peer = row.get(0)?;
        let kind: String = row.get(1)?;
        if kind == "biome_web_usage"
            && device_origin(db, peer, &row.get::<_, String>(2)?)? != "Local"
        {
            continue;
        }
        ids.entry(kind).or_default().push(peer);
    }
    let mut linked = false;
    for (kind, peers) in ids {
        if peers.len() == 1 {
            let label = match kind.as_str() {
                "biome_web_usage" => "Local Biome site activity",
                "browser_cookie" => "Cookie from this site",
                _ => "Cached site resource",
            };
            safe_link(db, out, peers[0], label)?;
            linked = true;
        }
    }
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='mac_web_network')",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        let mut logs=db.prepare("SELECT min(n.event_id),n.category FROM web_activity a JOIN web_sources s ON s.id=a.source_id
        JOIN mac_web_network n ON n.scope=s.scope AND n.domain=?2 JOIN events e ON e.id=n.event_id
        WHERE a.event_id=?1 AND e.user=s.account AND s.account<>''
        AND abs(julianday(replace(n.stamp,' UTC',''))-julianday(replace(?3,' UTC','')))<=300.0/86400
        GROUP BY n.category HAVING count(*)=1")?;
        let mut records = logs.query(params![id, domain, stamp])?;
        while let Some(row) = records.next()? {
            let peer: i64 = row.get(0)?;
            let category: String = row.get(1)?;
            link(db, out, Some(peer), &category)?;
            if let Some(note) = out.links.last_mut() {
                note.summary = format!("{domain} appeared in a native log near this event.")
            }
            linked = true;
        }
    }
    if linked {
        out.details.push("The same domain appears within five minutes in this collection and account. Domain matches alone cannot establish the page visited or private browsing.".into());
        if out.confidence == "Recorded" {
            out.confidence = "Inferred".into();
            out.reason =
                "Related site activity found. The original browser visit remains unconfirmed."
                    .into();
        }
    }
    Ok(())
}

// Only explicit fields in native DNS / networking records. Ignore redactions,
// generic URL mentions and messages naming several different endpoints.
pub(crate) fn network_host(
    process: &str,
    subsystem: &str,
    message: &str,
) -> Option<(String, &'static str)> {
    let dns = process.ends_with("/mDNSResponder") || subsystem == "com.apple.mDNSResponder";
    if !dns && !matches!(subsystem, "com.apple.network" | "com.apple.CFNetwork") {
        return None;
    }
    let mut found = None;
    for token in message.split_ascii_whitespace() {
        let Some((key, value)) = token.split_once('=') else {
            continue;
        };
        if !(dns && matches!(key, "qname" | "query_name")
            || !dns && matches!(key, "hostname" | "host" | "server_name"))
        {
            continue;
        }
        let raw = value.trim_matches(['"', ',', ';']).trim_end_matches('.');
        if !raw.contains('.')
            || raw.contains(['@', '/', ':', '#', '?'])
            || !raw.bytes().any(|b| b.is_ascii_alphabetic())
        {
            return None;
        }
        let domain = site(&format!("https://{raw}"))?;
        if found.as_ref().is_some_and(|s| s != &domain) {
            return None;
        }
        found = Some(domain);
    }
    Some((
        found?,
        if dns {
            "DNS query in Unified Logs"
        } else {
            "Network host in Unified Logs"
        },
    ))
}

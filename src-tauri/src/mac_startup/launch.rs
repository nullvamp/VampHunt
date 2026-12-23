//! Compare launchd activity with a second record produced by the child.
use super::{has, link, Review};
use chrono::NaiveDateTime;
use rusqlite::{params, Connection, OptionalExtension, Result};

pub(crate) fn index_launches(db: &Connection, source: &str) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS mac_launch_events(
        event_id INTEGER PRIMARY KEY,scope TEXT,domain TEXT,uid INTEGER,label TEXT,
        child TEXT,state TEXT,name TEXT,reason TEXT);
        CREATE INDEX IF NOT EXISTS mac_launch_job ON mac_launch_events(scope,label,domain,uid);
        CREATE INDEX IF NOT EXISTS mac_launch_pid ON mac_launch_events(scope,child);",
    )?;
    db.execute("INSERT OR REPLACE INTO mac_launch_events
        SELECT e.id,m.scope,l.domain,l.domain_uid,l.job_label,cast(l.child_pid AS TEXT),l.launch_state,l.child_name,l.launch_reason
        FROM source.macos_launchd l CROSS JOIN events e JOIN macos_index m ON m.event_id=e.id
        WHERE e.source_database=?1 AND e.source_table='macos_activity' AND e.source_sql_rowid=l.activity_row
        AND e.process='/sbin/launchd'",[source])?;
    db.execute("INSERT OR REPLACE INTO relationships(source_type,source_value,target_type,target_value,relation,first_seen,last_seen,event_count)
        SELECT 'Mac collection',a.scope,'launchd job',a.domain||coalesce('/'||a.uid,'')||'/'||a.label||' @ '||a.scope,
        'launchd activity',min(e.timestamp_utc),max(e.timestamp_utc),count(*)
        FROM mac_launch_events a JOIN events e ON a.event_id=e.id
        WHERE e.source_database=?1 GROUP BY 2,4",[source])?;
    Ok(())
}

pub(super) struct Job<'a> {
    pub scope: &'a str,
    pub label: &'a str,
    pub daemon: bool,
    pub uid: Option<i64>,
    pub account: Option<&'a str>,
    pub program: &'a str,
}
struct Change {
    event: i64,
    child: String,
    name: Option<String>,
    domain: String,
    uid: Option<i64>,
    reason: Option<String>,
    boot: Option<String>,
    stamp: Option<String>,
    clock_ok: bool,
    state: String,
}
fn instant(value: &str) -> Option<NaiveDateTime> {
    NaiveDateTime::parse_from_str(value, "%Y-%m-%d %H:%M:%S%.f UTC").ok()
}
fn matching_name(name: &str, path: &str) -> bool {
    if name.starts_with('/') {
        name == path
    } else {
        path.rsplit('/').next() == Some(name)
    }
}

struct Match {
    launch: Change,
    child: Option<i64>,
    conflict: Option<i64>,
    note: Option<&'static str>,
}
impl Job<'_> {
    // The target path is checked independently of the PID. Check the entire
    // short window for a second path before accepting any positive match.
    fn compare(&self, db: &Connection, entry: Change) -> Result<Match> {
        let mut result = Match {
            launch: entry,
            child: None,
            conflict: None,
            note: None,
        };
        let e = &result.launch;
        if e.name
            .as_ref()
            .is_some_and(|name| !matching_name(name, self.program))
        {
            result.note =
                Some("The program name reported by launchd differs from the configured target.");
            return Ok(result);
        }
        let (Some(boot), Some(at)) = (&e.boot, e.stamp.as_deref().and_then(instant)) else {
            return Ok(result);
        };
        if !e.clock_ok {
            return Ok(result);
        }
        let mut q = db.prepare_cached(
            "SELECT p.id,p.process,p.timestamp_utc,m.uid,p.user,c.confidence,l.basis
            FROM mac_log_review l CROSS JOIN events p JOIN macos_index m ON m.event_id=p.id
            LEFT JOIN mac_log_check c ON c.event_id=p.id
            WHERE l.boot=?1 AND l.pid=?2 AND l.exported=0 AND l.collection=?3 AND p.id=l.event_id
            AND m.scope=?3 AND p.artifact_type='macos_unified'
            AND p.process LIKE '/%' AND p.process NOT IN ('/usr/libexec/xpcproxy','/sbin/launchd')
            AND p.timestamp_utc BETWEEN ?4 AND ?5 ORDER BY p.timestamp_utc,p.id LIMIT 2049",
        )?;
        let bound = |n: i64| {
            (at + chrono::Duration::seconds(n))
                .format("%Y-%m-%d %H:%M:%S%.6f UTC")
                .to_string()
        };
        let mut rows = q.query(params![boot, e.child, self.scope, bound(-2), bound(2)])?;
        let mut n = 0;
        while let Some(r) = rows.next()? {
            n += 1;
            if n > 2048 {
                result.child = None;
                break;
            }
            if r.get::<_, Option<String>>(5)?.as_deref() == Some("Unknown")
                || !r
                    .get::<_, Option<String>>(6)?
                    .is_some_and(|s| s.starts_with("Matching boot clock"))
            {
                continue;
            }
            let path: String = r.get(1)?;
            let id = r.get::<_, i64>(0)?;
            if path != self.program {
                result.conflict = Some(id);
                result.note = Some(
                    "The same child PID names another executable within two seconds of the launch.",
                );
                break;
            }
            if let Some(uid) = e.uid {
                let actual = r.get::<_, Option<i64>>(3)?;
                if actual == Some(0xaaaa_aaaa) || actual.is_none() {
                    continue;
                }
                if actual != Some(uid) {
                    result.conflict = Some(id);
                    result.note = Some("The child user ID differs from the launch domain.");
                    break;
                }
            }
            if let Some(expected) = self.account {
                let user = r.get::<_, Option<String>>(4)?;
                let root_uid = expected == "root" && r.get::<_, Option<i64>>(3)? == Some(0);
                if !(root_uid && user.is_none()) && user.as_deref() != Some(expected) {
                    continue;
                }
            }
            result.child.get_or_insert(id);
        }
        if result.child.is_some() && result.note.is_none() {
            // A different job using this PID on the same boot is ambiguous.
            let other=db.query_row("SELECT j.event_id FROM mac_launch_events j JOIN mac_log_review l ON l.event_id=j.event_id
                JOIN events e ON e.id=j.event_id WHERE j.scope=?1 AND j.child=?2 AND l.boot=?3
                AND (j.label<>?4 OR j.domain<>?5 OR j.uid IS NOT ?6)
                AND e.timestamp_utc BETWEEN ?7 AND ?8 LIMIT 1",params![self.scope,e.child,boot,self.label,e.domain,e.uid,bound(-2),bound(2)],|r|r.get(0)).optional()?;
            if other.is_some() {
                result.conflict = other;
                result.note =
                    Some("More than one launch job claimed this PID in the same time window.");
            }
        }
        Ok(result)
    }
    pub(super) fn check(&self, db: &Connection, shown: &mut Review) -> Result<bool> {
        if !has(db, "mac_launch_events")?
            || !has(db, "mac_log_review")?
            || (!self.daemon && self.account.is_some() && self.uid.is_none())
        {
            return Ok(false);
        }
        let mut stmt=db.prepare_cached("SELECT j.event_id,j.child,j.name,j.domain,j.uid,j.reason,l.boot,e.timestamp_utc,
            coalesce(l.basis LIKE 'Matching boot clock%' AND c.confidence IS NOT 'Unknown',0),j.state
            FROM mac_launch_events j JOIN mac_log_review l ON j.event_id=l.event_id JOIN events e ON e.id=j.event_id
            LEFT JOIN mac_log_check c ON c.event_id=j.event_id
            WHERE j.scope=?1 AND j.label=?2 AND l.exported=0 AND l.collection=j.scope AND
              ((?3 AND j.domain='system' AND j.uid IS NULL) OR
               (NOT ?3 AND j.domain IN ('gui','user') AND j.uid IS NOT NULL AND (?4 IS NULL OR j.uid=?4)))
            ORDER BY j.state='spawned' DESC,e.timestamp_utc DESC,j.event_id LIMIT 65")?;
        let rows = stmt.query_map(
            params![self.scope, self.label, self.daemon, self.uid],
            |r| {
                Ok(Change {
                    event: r.get(0)?,
                    child: r.get(1)?,
                    name: r.get(2)?,
                    domain: r.get(3)?,
                    uid: r.get(4)?,
                    reason: r.get(5)?,
                    boot: r.get(6)?,
                    stamp: r.get(7)?,
                    clock_ok: r.get(8)?,
                    state: r.get(9)?,
                })
            },
        )?;
        let mut best: Option<Match> = None;
        for (i, row) in rows.enumerate() {
            if i == 64 {
                shown
                    .details
                    .push("Only the first 64 launch records were checked.".into());
                break;
            }
            let candidate = self.compare(db, row?)?;
            if candidate.note.is_some() || candidate.child.is_some() || best.is_none() {
                best = Some(candidate)
            }
            if best
                .as_ref()
                .is_some_and(|x| x.note.is_some() || x.child.is_some())
            {
                break;
            }
        }
        let Some(found) = best else { return Ok(false) };
        let e = &found.launch;
        let domain = match e.uid {
            Some(uid) => format!("{}/{uid}", e.domain),
            None => e.domain.clone(),
        };
        shown.details.push(format!(
            "{domain}/{} · Child PID {} · {}",
            self.label, e.child, e.state
        ));
        if let Some(reason) = &e.reason {
            shown
                .details
                .push(format!("Launch reason recorded by launchd · {reason}"))
        }
        link(db, shown, Some(e.event), "Launchd record")?;
        if let Some(note) = found.note {
            shown.confidence = "Conflicting evidence".into();
            shown.reason = note.into();
            link(db, shown, found.conflict, "Conflicting record")?;
        } else if let Some(child) = found.child {
            shown.confidence = "Confirmed".into();
            shown.reason="Launchd recorded this job running. The child logged the exact configured executable on the same Mac and boot within two seconds.".into();
            link(db, shown, Some(child), "Child process log")?;
        } else {
            shown.confidence = "Corroborated".into();
            shown.reason="Launchd recorded the matching job. A separate child record could not verify the configured executable.".into();
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn logs() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE macos_index(event_id INTEGER PRIMARY KEY,scope TEXT,uid INTEGER);
            CREATE TABLE events(id INTEGER PRIMARY KEY,process TEXT,user TEXT,timestamp_utc TEXT,artifact_type TEXT,summary TEXT);
            CREATE TABLE mac_launch_events(event_id INTEGER PRIMARY KEY,scope TEXT,domain TEXT,uid INTEGER,label TEXT,child TEXT,state TEXT,name TEXT,reason TEXT);
            CREATE TABLE mac_log_review(event_id INTEGER PRIMARY KEY,collection TEXT,boot TEXT,pid TEXT,exported INTEGER,basis TEXT);
            CREATE TABLE mac_log_check(event_id INTEGER PRIMARY KEY,confidence TEXT);
            INSERT INTO macos_index VALUES(1,'Mac',0),(2,'Mac',501);
            INSERT INTO mac_launch_events VALUES(1,'Mac','gui',501,'test.job','93','spawned','Helper','ipc (mach)');
            INSERT INTO mac_log_review VALUES(1,'Mac','boot','1',0,'Matching boot clock'),(2,'Mac','boot','93',0,'Matching boot clock');
            INSERT INTO events VALUES(1,'/sbin/launchd',NULL,'2026-12-22 10:00:00.048211 UTC','macos_unified','Started job'),
            (2,'/opt/Helper','dana','2026-12-22 10:00:00.257830 UTC','macos_unified','Child message');").unwrap();
        db
    }
    fn inspect(db: &Connection) -> Review {
        let mut out = Review::default();
        Job {
            scope: "Mac",
            label: "test.job",
            program: "/opt/Helper",
            daemon: false,
            uid: Some(501),
            account: Some("dana"),
        }
        .check(db, &mut out)
        .unwrap();
        out
    }
    #[test]
    fn requires_same_boot_clock_child_and_collection() {
        let db = logs();
        let shown = inspect(&db);
        assert_eq!(shown.confidence, "Confirmed");
        assert_eq!(shown.links.len(), 2);
        for sql in [
            "UPDATE mac_log_review SET boot=NULL WHERE event_id=2",
            "UPDATE mac_log_review SET boot='other' WHERE event_id=1",
            "UPDATE mac_log_review SET basis='Header estimate' WHERE event_id=2",
            "UPDATE mac_log_review SET exported=1 WHERE event_id=2",
            "UPDATE mac_log_review SET pid='94' WHERE event_id=2",
            "UPDATE macos_index SET scope='Mac2' WHERE event_id=2",
            "UPDATE events SET timestamp_utc='2026-12-22 10:00:02.048212 UTC' WHERE id=2",
            "UPDATE events SET timestamp_utc=NULL WHERE id=1",
            "INSERT INTO mac_log_check VALUES(1,'Unknown')",
            "UPDATE events SET process='/usr/libexec/xpcproxy' WHERE id=2",
        ] {
            let db = logs();
            db.execute_batch(sql).unwrap();
            let r = inspect(&db);
            assert_eq!(r.confidence, "Corroborated", "{sql}");
            assert_eq!(r.links.len(), 1);
        }
    }
    #[test]
    fn isolates_other_jobs_and_reports_ambiguous_processes() {
        for sql in [
            "UPDATE mac_launch_events SET label='test.job.extra'",
            "UPDATE mac_launch_events SET domain='system'",
            "UPDATE mac_launch_events SET scope='Mac2'",
            "UPDATE mac_launch_events SET uid=502",
            "UPDATE mac_log_review SET exported=1 WHERE event_id=1",
        ] {
            let db = logs();
            db.execute_batch(sql).unwrap();
            assert!(inspect(&db).links.is_empty(), "{sql}");
        }
        for sql in ["UPDATE macos_index SET uid=502 WHERE event_id=2",
            "UPDATE events SET process='/other/Helper' WHERE id=2",
            "UPDATE mac_launch_events SET name='Other'",
            "INSERT INTO events SELECT 3,'/other/Helper',user,timestamp_utc,artifact_type,summary FROM events WHERE id=2;
                INSERT INTO macos_index VALUES(3,'Mac',501);
                INSERT INTO mac_log_review SELECT 3,collection,boot,pid,exported,basis FROM mac_log_review WHERE event_id=2",
            "INSERT INTO events SELECT 3,process,user,timestamp_utc,artifact_type,summary FROM events WHERE id=1;
                INSERT INTO mac_launch_events SELECT 3,scope,domain,uid,'other.job',child,state,name,reason FROM mac_launch_events;
                INSERT INTO mac_log_review SELECT 3,collection,boot,pid,exported,basis FROM mac_log_review WHERE event_id=1"] {
            let db=logs();
            db.execute_batch(sql).unwrap();
            assert_eq!(inspect(&db).confidence,"Conflicting evidence","{sql}");
        }
    }
}

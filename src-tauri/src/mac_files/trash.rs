//! Reconstruct path operations from the case indexes at review time. A later
//! job can supply missing evidence or invalidate a previously unique match.
use crate::mac_recovery::{link, path_key, Review};
use chrono::NaiveDateTime;
use rusqlite::{Connection, Result};

mod snapshots;
#[cfg(test)]
mod tests;
pub(crate) use snapshots::index as index_snapshots;

#[derive(serde::Serialize, Debug)]
pub(crate) struct Action {
    pub label: &'static str,
    pub confidence: &'static str,
    pub time: String,
}

const MOVE: &str = "Moved to Trash";
const REMOVE: &str = "Removed from Trash";
const RESTORE: &str = "Returned to original path";
const OUT: &str = "Moved out of Trash";

fn observed(label: &'static str, time: &str) -> Action {
    Action {
        label,
        confidence: "Confirmed",
        time: time.into(),
    }
}

fn unknown(label: &'static str) -> Action {
    Action {
        label,
        confidence: "Unknown",
        time: "No reliable time".into(),
    }
}

fn has(db: &Connection, name: &str) -> Result<bool> {
    db.prepare_cached("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?)")?
        .query_row([name], |r| r.get(0))
}

fn file_id(id: Option<&str>) -> Option<u64> {
    id?.parse().ok().filter(|v| *v > 0 && *v < u64::MAX)
}

fn absolute(path: &str) -> Option<String> {
    if !path.starts_with('/') || path.starts_with("//") || path.chars().any(char::is_control) {
        return None;
    }
    path_key(path)
}

fn trash_path(key: &str) -> bool {
    let mut parts = key.split('/');
    match (parts.next(), parts.next(), parts.next()) {
        (Some("Users"), Some(_), Some(".Trash")) | (Some("private"), Some("var"), Some("root")) => {
            if key.starts_with("private/") && parts.next() != Some(".Trash") {
                return false;
            }
            parts.next().is_some()
        }
        (Some(".Trashes"), Some(uid), Some(_)) => uid.parse::<u32>().is_ok(),
        (Some("Volumes"), Some(_), Some(".Trashes")) => {
            parts.next().is_some_and(|uid| uid.parse::<u32>().is_ok()) && parts.next().is_some()
        }
        _ => false,
    }
}

struct Item {
    scope: String,
    path: String,
    original: Option<String>,
    identity: Option<u64>,
    present: bool,
    indexed: bool,
}

#[derive(Debug)]
struct Record {
    id: i64,
    kind: String,
    identity: Option<u64>,
    time: Option<String>,
    mask: i64,
    // The first audit pathname is the source. The observations table
    // indexes both sides without ordering, so use events.path for direction.
    first: Option<String>,
    other: Option<String>,
}

impl Record {
    fn rename<'a>(&'a self, key: &'a str) -> Option<(&'a str, &'a str)> {
        if self.kind != "macos_file_rename" {
            return None;
        }
        let first = self.first.as_deref()?;
        let peer = self.other.as_deref()?;
        if first == key {
            Some((key, peer))
        } else if first == peer {
            Some((peer, key))
        } else {
            None
        }
    }
    fn journal(&self, mask: i64) -> bool {
        self.kind == "journal" && self.mask & mask != 0
    }
    fn unlink(&self, key: &str) -> bool {
        self.kind == "macos_file_unlink"
            && self.first.as_deref() == Some(key)
            && self.other.is_none()
    }
}

// Bound work for paths used by many operations. A partial set must never
// supply a unique candidate. Failed and unknown outcomes cannot qualify.
fn records(db: &Connection, scope: &str, key: &str) -> Result<Option<Vec<Record>>> {
    let mut q=db.prepare_cached("SELECT o.event_id,o.kind,o.file_id,e.timestamp_utc,o.mask,e.path,
        (SELECT b.path FROM mac_observations b WHERE b.event_id=o.event_id AND b.scope=o.scope AND b.path<>o.path LIMIT 1)
        FROM mac_observations o JOIN events e ON e.id=o.event_id
        WHERE o.scope=?1 AND o.path=?2 AND ((o.kind='journal' AND (o.mask & 10)<>0)
        OR (o.outcome=0 AND o.kind LIKE 'macos_file_%')) LIMIT 33")?;
    let rows = q
        .query_map([scope, key], |r| {
            let time = r
                .get::<_, Option<String>>(3)?
                .filter(|t| NaiveDateTime::parse_from_str(t, "%Y-%m-%d %H:%M:%S%.f UTC").is_ok());
            Ok(Record {
                id: r.get(0)?,
                kind: r.get(1)?,
                identity: file_id(r.get_ref(2)?.as_str().ok()),
                time,
                mask: r.get(4)?,
                first: r.get_ref(5)?.as_str().ok().and_then(absolute),
                other: r.get(6)?,
            })
        })?
        .collect::<Result<Vec<_>>>()?;
    Ok((rows.len() <= 32).then_some(rows))
}

fn add(db: &Connection, out: &mut Review, id: i64, role: &str) -> Result<()> {
    if !out.links.iter().any(|v| v.event_id == id) {
        link(db, out, Some(id), role)?;
    }
    Ok(())
}

fn ambiguous(out: &mut Review, reason: &str) {
    out.activity.push(unknown(MOVE));
    out.activity.push(unknown(REMOVE));
    out.details.push(reason.into());
}

// An emptied Trash may have no remaining Finder records. The audit row
// still establishes its own operation, independently of any path reuse.
pub(crate) fn audit(db: &Connection, id: i64, kind: &str, out: &mut Review) -> Result<()> {
    let mut q = db.prepare_cached(
        "SELECT o.scope,o.path,e.path,e.timestamp_utc FROM mac_observations o
        JOIN events e ON e.id=o.event_id WHERE o.event_id=? AND o.outcome=0 LIMIT 3",
    )?;
    let mut rows = q.query([id])?;
    let Some(r) = rows.next()? else { return Ok(()) };
    let Some(first) = r.get_ref(2)?.as_str().ok().and_then(absolute) else {
        return Ok(());
    };
    let scope: String = r.get(0)?;
    let time: Option<String> = r.get(3)?;
    let a: String = r.get(1)?;
    let b = rows.next()?.map(|r| r.get::<_, String>(1)).transpose()?;
    let (key, label) = match (kind, b.as_deref()) {
        ("macos_file_rename", Some(second)) if rows.next()?.is_none() => {
            let target = if first == a {
                second
            } else if first == second {
                &a
            } else {
                return Ok(());
            };
            match (trash_path(&first), trash_path(target)) {
                (true, false) => (&first[..], OUT),
                (false, true) => (target, MOVE),
                _ => return Ok(()),
            }
        }
        ("macos_file_unlink" | "macos_file_rmdir", None) if a == first && trash_path(&first) => {
            (&first[..], REMOVE)
        }
        _ => return Ok(()),
    };
    out.activity.push(match time {
        Some(t) if NaiveDateTime::parse_from_str(&t, "%Y-%m-%d %H:%M:%S%.f UTC").is_ok() => {
            observed(label, &t)
        }
        _ => unknown(label),
    });
    if label == REMOVE {
        out.details.push(
            "Removal applies to this path. Other copies or hard links may still exist.".into(),
        );
    }
    if has(db, "mac_files")? {
        let finder:Option<i64>=db.query_row("SELECT CASE WHEN count(*)=1 THEN min(event_id) END FROM mac_files
            WHERE scope=? AND target=? AND kind IN ('macos_files_trash','macos_files_putback') AND note IS NULL",
            (&scope,format!("/{key}")),|r|r.get(0))?;
        link(db, out, finder, "Finder record at this path")?;
    }
    Ok(())
}

pub(crate) fn review(db: &Connection, id: i64, kind: &str, out: &mut Review) -> Result<()> {
    let indexed = kind == "macos_files_index";
    let present = kind == "macos_files_trash";
    let observations = has(db, "mac_observations")?;
    if indexed && !observations {
        return Ok(());
    }
    let (scope, target, origin, inferred): (String, Option<String>, Option<String>, bool) = db
        .query_row(
            "SELECT scope,target,original,note IS NOT NULL FROM mac_files WHERE event_id=?",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
    let Some(path) = target.as_deref().and_then(absolute) else {
        if !indexed {
            ambiguous(out, "The capture has no complete Trash path.");
        }
        return Ok(());
    };
    if inferred && !indexed {
        ambiguous(
            out,
            "The parent folder's destination cannot date a move of this individual file.",
        );
        return Ok(());
    }
    let mut item = Item {
        scope,
        path,
        original: origin.as_deref().and_then(absolute),
        identity: None,
        present,
        indexed,
    };
    if !indexed && (origin.is_some() && item.original.is_none() || !trash_path(&item.path)) {
        ambiguous(
            out,
            "A complete, unambiguous path is required to compare these records.",
        );
        return Ok(());
    }
    let mut observed_path = Vec::new();
    if observations {
        let Some(rows) = records(db, &item.scope, &item.path)? else {
            if !indexed {
                ambiguous(
                    out,
                    "Too many changes share this path to isolate one operation.",
                );
            }
            return Ok(());
        };
        observed_path = rows;
        if indexed {
            let raw: Option<String> = db.query_row(
                "SELECT file_id FROM mac_files WHERE event_id=?",
                [id],
                |r| r.get(0),
            )?;
            let Some(fid) = file_id(raw.as_deref()) else {
                return Ok(());
            };
            item.identity = Some(fid);
            if !trash_path(&item.path) {
                let destinations: Vec<_> = observed_path
                    .iter()
                    .filter(|r| r.identity == Some(fid))
                    .filter_map(|r| r.rename(&item.path))
                    .filter(|(a, b)| *a == item.path && trash_path(b))
                    .map(|(_, b)| b.to_owned())
                    .collect();
                match destinations.as_slice() {
                    [dest] => {
                        item.original = Some(std::mem::replace(&mut item.path, dest.clone()));
                        let Some(rows) = records(db, &item.scope, &item.path)? else {
                            return Ok(());
                        };
                        observed_path = rows;
                    }
                    [] => {
                        // A successful unlink outside Trash is also useful when
                        // only an obsolete Spotlight entry remains.
                        let hits: Vec<_> = observed_path
                            .iter()
                            .filter(|r| r.identity == Some(fid) && r.unlink(&item.path))
                            .collect();
                        if let [hit] = hits.as_slice() {
                            if let Some(t) = &hit.time {
                                out.activity.push(observed("Indexed path removed", t));
                                add(db, out, hit.id, "Audit removal of indexed path")?;
                                out.details.push("The path and file ID match. Other copies or hard links may still exist.".into());
                            }
                        }
                        return Ok(());
                    }
                    _ => {
                        ambiguous(out, "Several moves match the indexed path and ID.");
                        return Ok(());
                    }
                }
            }
        } else if !observed_path.is_empty() {
            let mut s = db.prepare_cached(
                "SELECT b.event_id,b.file_id FROM mac_files a JOIN mac_files b
                ON b.scope=a.scope AND b.target IN (a.target,a.original)
                WHERE a.event_id=? AND b.kind='macos_files_index' AND b.file_id IS NOT NULL
                AND (a.size IS NULL OR b.size IS NULL OR a.size=b.size) LIMIT 3",
            )?;
            let indexes = s
                .query_map([id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?
                .collect::<Result<Vec<_>>>()?;
            if let [(index, raw)] = indexes.as_slice() {
                item.identity = file_id(Some(raw));
                if item.identity.is_some()
                    && observed_path.iter().any(|r| r.identity == item.identity)
                {
                    add(db, out, *index, "Spotlight path and file ID")?;
                }
            } else if indexes.len() > 1 && (indexes.len() > 2 || indexes[0].1 != indexes[1].1) {
                ambiguous(
                    out,
                    "Several Spotlight references could describe different files at these paths.",
                );
                return Ok(());
            } else if indexes.len() == 2 {
                item.identity = file_id(Some(&indexes[0].1));
            }
        }
    }
    if indexed {
        item.present=db.prepare_cached("SELECT EXISTS(SELECT 1 FROM mac_files WHERE scope=? AND target=? AND kind='macos_files_trash')")?
            .query_row((&item.scope,format!("/{}",item.path)),|r|r.get(0))?;
        if observed_path.is_empty() {
            return Ok(());
        }
    }
    assess(db, id, item, &observed_path, out)
}

fn assess(db: &Connection, id: i64, item: Item, rows: &[Record], out: &mut Review) -> Result<()> {
    let key = &item.path;
    let mut identity = item.identity;
    let mut entering = None;
    let mut leaving = None;
    let mut renamed = None;
    let mut removed = None;
    for r in rows {
        if let Some(fid) = r.identity {
            if identity.is_some_and(|v| v != fid) {
                ambiguous(
                    out,
                    "The file IDs disagree. The same path may have been used for different files.",
                );
                return Ok(());
            }
            identity = Some(fid);
        }
        let collision = if r.kind == "journal" {
            (r.journal(8) && renamed.replace(r).is_some())
                || (r.journal(2) && removed.replace(r).is_some())
        } else if let Some((a, b)) = r.rename(key) {
            if b == key {
                trash_path(a)
                    || item.original.as_deref().is_some_and(|s| s != a)
                    || entering.replace(r).is_some()
            } else {
                trash_path(b)
                    || leaving
                        .replace((
                            r,
                            if item.original.as_deref() == Some(b) {
                                RESTORE
                            } else {
                                OUT
                            },
                        ))
                        .is_some()
            }
        } else if r.kind == "macos_file_rename"
            || r.kind == "macos_file_create"
            || r.kind == "macos_file_mkdir"
        {
            true
        } else if r.unlink(key)
            || (r.kind == "macos_file_rmdir" && r.first.as_ref() == Some(key) && r.other.is_none())
        {
            leaving.replace((r, REMOVE)).is_some()
        } else {
            false
        };
        if collision {
            ambiguous(
                out,
                "Competing operations or incomplete paths prevent a reliable reconstruction.",
            );
            return Ok(());
        }
    }
    if item.present && (leaving.is_some() || removed.is_some()) {
        ambiguous(out,"The captured file is still present. A removal or move at this path could belong to a different copy.");
        return Ok(());
    }
    if let (Some(a), Some((b, _))) = (entering, leaving) {
        if a.identity.is_none()
            || a.identity != b.identity
            || !matches!((&a.time,&b.time),(Some(t),Some(u)) if t<u)
        {
            ambiguous(
                out,
                "The two audit operations need a matching file ID and an unambiguous time order.",
            );
            return Ok(());
        }
    }
    if let Some((r, action)) = leaving {
        if action != REMOVE && removed.is_some() {
            ambiguous(out,"The journal records a removal and the audit trail records a move. Check for path reuse.");
            return Ok(());
        }
        if entering.is_none()
            && (r.identity.is_none()
                || !(item.identity == r.identity
                    || removed.is_some_and(|j| j.identity == r.identity && action == REMOVE)
                    || (action == RESTORE && renamed.is_some_and(|j| j.identity == r.identity))))
        {
            add(db, out, r.id, "Audit candidate at this path")?;
            out.details.push(
                "A matching pathname alone cannot tie this operation to the Finder entry.".into(),
            );
            leaving = None;
        }
    }
    let window = if item.present && !item.indexed {
        snapshots::estimate(db, id)?
    } else {
        None
    };
    let mut confirmed = false;
    if let Some(r) = entering {
        let both_paths = item.original.is_some();
        let identity_matches = r.identity.is_some()
            && (item.identity == r.identity || renamed.is_some_and(|j| j.identity == r.identity));
        if let Some(time) = r.time.as_deref().filter(|_| both_paths || identity_matches) {
            if let Some(w) = &window {
                out.details.push(w.note.clone());
                if !w.contains(time) {
                    add(db, out, r.id, "Audit move outside snapshot range")?;
                    ambiguous(out,"The audit time falls outside the snapshot range. Verify the clocks and check for path reuse.");
                    return Ok(());
                }
            }
            out.activity.push(observed(MOVE, time));
            add(db, out, r.id, "Audit move into Trash")?;
            confirmed = true;
        } else {
            add(db, out, r.id, "Audit candidate at this path")?;
            out.details.push(
                "The move lacks a time, an independent source path or a matching file ID.".into(),
            );
            leaving = None;
        }
    }
    if entering.is_none() {
        if let Some(window) = window {
            out.activity.push(Action {
                label: MOVE,
                confidence: "Estimated",
                time: format!("{} to {}", window.start, window.end),
            });
            out.details.push(window.note);
        }
    }
    if let Some(r) = renamed {
        add(db, out, r.id, "FSEvents rename at Trash path")?;
        if entering.is_none() && out.activity.is_empty() {
            if let (Some(origin), Some(fid)) = (item.original.as_deref(), r.identity) {
                if let Some(prior) = records(db, &item.scope, origin)? {
                    estimate(db, out, &prior, rows, fid, origin, key)?;
                }
            }
        }
    }
    if out.activity.is_empty() {
        out.activity.push(unknown(MOVE));
    }
    if let Some((r, action)) = leaving {
        if let Some(time) = &r.time {
            out.activity.push(observed(action, time));
            add(
                db,
                out,
                r.id,
                if action == REMOVE {
                    "Audit removal"
                } else {
                    "Audit move out of Trash"
                },
            )?;
            if action == REMOVE {
                out.details.push("The audit record confirms removal of this path. Copies, hard links or recoverable data may remain.".into());
            }
            if !item.indexed {
                out.reason="Finder retained the original location. The audit trail records a subsequent operation at the Trash path.".into();
            }
        }
    }
    if out.activity.len() == 1 {
        out.activity.push(unknown(REMOVE));
    }
    if let Some(r) = removed {
        add(db, out, r.id, "FSEvents removal at Trash path")?;
    }
    if removed.is_some() || renamed.is_some() {
        out.details
            .push("FSEvents records changes in sequence without an independent event time.".into());
    }
    if confirmed && !item.indexed && leaving.is_none() {
        out.reason=if item.present {"This file was present in the captured Trash. The audit trail records a move to this path."}
            else {"Finder retained the original location. The audit trail records a move to this Trash path."}.into();
    }
    if !item.indexed && !item.present && out.activity.iter().any(|a| a.confidence != "Unknown") {
        out.confidence = "Put Back record".into();
        out.reason = "Finder retained a destination for this item. No matching regular file was captured at the Trash path.".into();
    }
    Ok(())
}

// A pair of journal renames with the same ID can be bracketed by dated,
// successful operations on that ID at the two different paths. Never use
// a filename, mtime, Spotlight date or the position in a log as a clock.
fn estimate(
    db: &Connection,
    out: &mut Review,
    prior: &[Record],
    current: &[Record],
    fid: u64,
    origin: &str,
    key: &str,
) -> Result<()> {
    let same = |r: &Record| r.identity == Some(fid);
    let changes = prior.iter().filter(|r| r.journal(8)).collect::<Vec<_>>();
    let [original] = changes.as_slice() else {
        return Ok(());
    };
    if !same(original)
        || prior.iter().any(|r| {
            r.identity.is_some() && !same(r)
                || r.journal(2)
                || matches!(
                    r.kind.as_str(),
                    "macos_file_unlink" | "macos_file_rename" | "macos_file_rmdir"
                )
        })
    {
        return Ok(());
    }
    add(db, out, original.id, "FSEvents rename at original path")?;
    let dated = |r: &&Record| {
        same(r)
            && r.time.is_some()
            && r.other.is_none()
            && matches!(
                r.kind.as_str(),
                "macos_file_chmod"
                    | "macos_file_chown"
                    | "macos_file_truncate"
                    | "macos_file_create"
                    | "macos_file_unlink"
            )
    };
    let a = prior
        .iter()
        .filter(dated)
        .filter(|r| r.first.as_deref() == Some(origin))
        .max_by_key(|r| &r.time);
    let b = current
        .iter()
        .filter(dated)
        .filter(|r| r.first.as_deref() == Some(key))
        .min_by_key(|r| &r.time);
    if let (Some(a), Some(b)) = (a, b) {
        if a.time < b.time {
            out.activity.push(Action {
                label: MOVE,
                confidence: "Estimated",
                time: format!(
                    "{} to {}",
                    a.time.as_ref().unwrap(),
                    b.time.as_ref().unwrap()
                ),
            });
            out.details.push(format!("Both journal paths and the two dated audit operations share file ID {fid}. The move itself has no recorded time."));
            add(db, out, a.id, "Last audit at original path")?;
            add(db, out, b.id, "First audit at Trash path")?;
        }
    }
    Ok(())
}

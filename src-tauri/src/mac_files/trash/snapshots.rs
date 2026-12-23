//! Compare exported, explicitly UTC-labelled filesystem snapshots. Only use
//! manifest records as data. Never resolve a path taken from the evidence.
use crate::{jobs::SourceManifestEntry, paths::readable};
use chrono::NaiveDateTime;
use rusqlite::{params, Connection, OptionalExtension, Result};
use serde::Deserialize;
use std::{collections::HashMap, fs, path::Path};

#[derive(Deserialize)]
struct Import {
    destination: String,
    items: Vec<Entry>,
}
#[derive(Deserialize)]
struct Entry {
    path: String,
    bytes: u64,
    sha256: String,
}
#[derive(PartialEq, Eq, Hash)]
pub(super) struct Capture<'a> {
    group: &'a str,
    suffix: &'a str,
    time: NaiveDateTime,
}

pub(super) fn split(name: &str) -> Option<(Capture<'_>, &str)> {
    // Do not infer the timezone of native Time Machine directory names.
    let (group, tail) = name.rsplit_once("/Snapshots/")?;
    let (date, relative) = tail.split_once('/')?;
    let time = ["%Y%m%dT%H%M%SZ", "%Y-%m-%dT%H-%M-%SZ", "%Y-%m-%dT%H:%M:%SZ"]
        .iter()
        .find_map(|fmt| {
            NaiveDateTime::parse_from_str(date, fmt)
                .ok()
                .filter(|t| t.format(fmt).to_string() == date)
        })?;
    let (suffix, path) = if let Some(p) = relative.strip_prefix("System/Volumes/Data/") {
        ("System/Volumes/Data", p)
    } else {
        ("", relative)
    };
    Some((
        Capture {
            group,
            suffix,
            time,
        },
        path,
    ))
}

pub(super) struct Window {
    pub start: String,
    pub end: String,
    pub note: String,
}
impl Window {
    pub fn contains(&self, time: &str) -> bool {
        let parse = |v: &str| NaiveDateTime::parse_from_str(v, "%Y-%m-%d %H:%M:%S%.f UTC");
        matches!((parse(&self.start),parse(time),parse(&self.end)),(Ok(a),Ok(b),Ok(c)) if a<=b && b<=c)
    }
}
pub(super) fn estimate(db: &Connection, id: i64) -> Result<Option<Window>> {
    if !super::has(db, "mac_trash_windows")? {
        return Ok(None);
    }
    db.query_row("SELECT first_utc,last_utc,digest,manifest,previous,current FROM mac_trash_windows WHERE event_id=?",[id],|r|{
        let (a,b,hash,manifest,before,after):(String,String,String,String,String,String)=
            (r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?);
        Ok(Window{start:a,end:b,note:format!(
            "Matching content in dated exports · {before} → {after}. Times come from UTC snapshot labels. A copy is also possible. SHA-256 {hash} · {manifest}")})
    }).optional()
}

fn slash(v: &str) -> String {
    readable(v).replace('\\', "/")
}

pub(crate) fn index(
    db: &Connection,
    source: &str,
    case_db: &Path,
    inputs: &[SourceManifestEntry],
) -> Result<()> {
    let Some(scope) = db
        .query_row(
            "SELECT scope FROM source.macos_files
        WHERE kind='macos_files_trash' AND note IS NULL AND original_path IS NOT NULL LIMIT 1",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()?
    else {
        return Ok(());
    };
    let scope = slash(&scope);
    let label = format!("{scope}/file");
    let Some((here, _)) = split(&label) else {
        return Ok(());
    };
    let current = here.time;
    let Some(case) = case_db.parent().and_then(Path::parent) else {
        return Ok(());
    };
    let Ok(root) = case.canonicalize() else {
        return Ok(());
    };
    let audit = root.join("AUDIT");
    if audit.canonicalize().ok().as_ref() != Some(&audit) {
        return Ok(());
    }
    let Ok(files) = fs::read_dir(&audit) else {
        return Ok(());
    };
    let mut matched = None;
    for file in files.flatten() {
        let name = file.file_name().to_string_lossy().into_owned();
        if !name.starts_with("evidence-import-")
            || !name.ends_with(".json")
            || !file.file_type().is_ok_and(|t| t.is_file())
            || !file.metadata().is_ok_and(|m| m.len() <= 128 * 1024 * 1024)
        {
            continue;
        }
        let Some(data) = fs::File::open(file.path())
            .ok()
            .and_then(|f| serde_json::from_reader::<_, Import>(std::io::BufReader::new(f)).ok())
        else {
            continue;
        };
        let base = slash(&data.destination);
        if !scope.starts_with(&format!("{base}/"))
            || !base.starts_with(&format!("{}/EVIDENCE/", slash(&root.to_string_lossy())))
        {
            continue;
        }
        if matched.is_some() {
            return Ok(());
        }
        matched = Some((name, base, data));
    }
    let Some((name, base, mut data)) = matched else {
        return Ok(());
    };
    // The most recent earlier export must actually contain the original.
    // Absence from a snapshot is never evidence of deletion.
    for entry in &mut data.items {
        entry.path = format!("{base}/{}", entry.path.replace('\\', "/"));
    }
    let relevant = data
        .items
        .iter()
        .filter_map(|e| {
            let (s, path) = split(&e.path)?;
            (s.group == here.group && s.suffix == here.suffix && s.time <= current)
                .then_some((s.time, path, e))
        })
        .collect::<Vec<_>>();
    let Some(prior) = relevant.iter().map(|x| x.0).filter(|t| *t < current).max() else {
        return Ok(());
    };
    let mut hashes = HashMap::new();
    let mut paths = HashMap::new();
    for (time, path, entry) in relevant {
        if time < prior {
            continue;
        }
        let Some(key) = super::path_key(path) else {
            continue;
        };
        if paths.insert((time, key), entry).is_some() {
            return Ok(());
        }
        *hashes.entry((time, &entry.sha256)).or_insert(0) += 1;
    }
    let verified = inputs
        .iter()
        .map(|e| (e.path.replace('\\', "/"), e))
        .collect::<HashMap<_, _>>();
    db.execute_batch("CREATE TABLE IF NOT EXISTS mac_trash_windows(
        event_id INTEGER PRIMARY KEY,first_utc TEXT,last_utc TEXT,digest TEXT,manifest TEXT,previous TEXT,current TEXT);")?;
    let mut q=db.prepare("SELECT f.event_id,f.target,f.original,f.size FROM mac_files f JOIN events e ON e.id=f.event_id
        WHERE e.source_database=? AND f.kind='macos_files_trash' AND f.note IS NULL AND f.original<>'' AND f.size>0")?;
    let mut rows = q.query([source])?;
    let mut save =
        db.prepare_cached("INSERT OR REPLACE INTO mac_trash_windows VALUES(?,?,?,?,?,?,?)")?;
    while let Some(r) = rows.next()? {
        let Some(target) = super::absolute(r.get_ref(1)?.as_str().unwrap_or("")) else {
            continue;
        };
        let Some(original) = super::absolute(r.get_ref(2)?.as_str().unwrap_or("")) else {
            continue;
        };
        if super::trash_path(&original)
            || paths.contains_key(&(current, original.clone()))
            || paths.contains_key(&(prior, target.clone()))
        {
            continue;
        }
        let (Some(before), Some(after)) = (
            paths.get(&(prior, original)),
            paths.get(&(current, target.clone())),
        ) else {
            continue;
        };
        let Some((_, leaf)) = target.rsplit_once('/') else {
            continue;
        };
        let Some(checked) = verified.get(leaf) else {
            continue;
        };
        if checked.size != r.get::<_, u64>(3)?
            || after.bytes != checked.size
            || before.bytes != after.bytes
            || checked.sha256 != after.sha256
            || before.sha256 != after.sha256
            || hashes.get(&(prior, &before.sha256)) != Some(&1)
            || hashes.get(&(current, &after.sha256)) != Some(&1)
        {
            continue;
        }
        let stamp = |t: NaiveDateTime| t.format("%Y-%m-%d %H:%M:%S UTC").to_string();
        save.execute(params![
            r.get::<_, i64>(0)?,
            stamp(prior),
            stamp(current),
            after.sha256,
            name,
            &before.path[base.len() + 1..],
            &after.path[base.len() + 1..]
        ])?;
    }
    Ok(())
}

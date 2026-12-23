//! Keep Finder references separate from the operations recorded by macOS.
pub(crate) mod trash;
use crate::mac_recovery::{link, Review};
use rusqlite::{Connection, OptionalExtension, Result};

fn related(db: &Connection, out: &mut Review, id: i64, role: &str, condition: &str) -> Result<()> {
    let mut q = db.prepare_cached(&format!(
        "SELECT b.event_id FROM mac_files a JOIN mac_files b
        ON a.scope=b.scope AND a.event_id<>b.event_id WHERE a.event_id=? AND {condition} LIMIT 2"
    ))?;
    let ids = q
        .query_map([id], |r| r.get(0))?
        .collect::<Result<Vec<i64>>>()?;
    match ids.as_slice() {
        [other] => link(db, out, Some(*other), role)?,
        [] => {}
        _ => out.details.push(format!(
            "Several records fit the {}. No single entry was selected.",
            role.to_lowercase()
        )),
    }
    Ok(())
}

pub(crate) fn review(db: &Connection, id: i64) -> Result<Option<Review>> {
    let Some((kind, note)) = db
        .query_row(
            "SELECT kind,note FROM mac_files WHERE event_id=?",
            [id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
        )
        .optional()?
    else {
        return Ok(None);
    };
    let (confidence,reason)=match kind.as_str(){
        "macos_files_recent"|"macos_files_application"=>("Listed","A recent items list referenced this item. Its list position and last-seen date cannot establish that it ran or was opened at a particular time."),
        "macos_files_server"=>("Listed","The recent server list holds a reference. A successful remote session requires separate evidence."),
        "macos_files_folder"|"macos_files_place"=>("Listed","Finder or a file dialog recorded this location. This entry does not establish which files were opened."),
        "macos_files_favorite"=>("Saved","This item was saved as a favorite. The setting does not show when it was visited."),
        "macos_files_search"=>("Recorded","Finder retained a search term. The list alone cannot identify a selected result."),
        "macos_files_shortcut"=>("Recorded","Spotlight associated a shortcut with this result. The source may contain the typed text and a last-used time."),
        "macos_files_trash"=>("Present","The captured Trash folder contains this file. Finder may also have saved its original location."),
        "macos_files_putback"=>("Metadata only","Finder retained Put Back metadata. No matching regular file was present in this capture. The item may have been restored, removed or omitted during collection."),
        "macos_files_index"=>("Indexed","Spotlight indexed this item. An index entry can outlive the file. Its update time describes the index, and a last-used date does not identify an actor."),
        "macos_files_core"=>("Indexed","CoreSpotlight can index app content without a corresponding local file. Check the original attributes before assigning a path."),
        "macos_files_warning"=>("Partial","Some metadata could not be read. Review the source and any missing Spotlight map files."),
        _=>return Ok(None),
    };
    let mut out = Review {
        confidence: confidence.into(),
        reason: reason.into(),
        ..Default::default()
    };
    if let Some(n) = note {
        out.details.push(n);
    }
    let user_record = matches!(
        kind.as_str(),
        "macos_files_recent" | "macos_files_application" | "macos_files_shortcut"
    );
    if user_record || kind == "macos_files_trash" {
        related(db,&mut out,id,"Matching Spotlight path",
            "b.kind='macos_files_index' AND a.target=b.target AND a.target<>'/' AND (a.size IS NULL OR b.size IS NULL OR a.size=b.size)")?;
        if user_record {
            related(db,&mut out,id,"Matching Trash destination",
                "b.kind='macos_files_trash' AND b.original=a.target AND b.account=a.account AND b.note IS NULL")?;
        } else {
            related(db,&mut out,id,"Matching recent item",
                "b.kind IN ('macos_files_recent','macos_files_application') AND b.target=a.original AND b.account=a.account AND a.note IS NULL")?;
        }
        if kind != "macos_files_shortcut" {
            related(db,&mut out,id,"Matching Spotlight shortcut",
                "b.kind='macos_files_shortcut' AND b.target=coalesce(a.original,a.target) AND b.account=a.account AND a.note IS NULL")?;
        }
        if db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='mac_web_index')",[],|r|r.get::<_,bool>(0))?{
            let mut q=db.prepare_cached("SELECT w.event_id FROM mac_files a JOIN mac_web_index w ON w.scope=a.scope AND w.account=a.account
              AND w.target=CASE WHEN a.kind='macos_files_trash' THEN a.original ELSE a.target END
              WHERE a.event_id=? AND a.note IS NULL AND w.kind='macos_web_download' AND w.target<>'' LIMIT 2")?;
            let ids=q.query_map([id],|r|r.get(0))?.collect::<Result<Vec<i64>>>()?;
            match ids.as_slice(){
                [other]=>link(db,&mut out,Some(*other),"Matching download path")?,
                []=>{},
                _=>out.details.push("Several downloads used the same destination. No single download was selected.".into()),
            }
        }
    }
    if kind == "macos_files_index" {
        related(db,&mut out,id,"Matching recent item path",
            "a.target=b.target AND a.target<>'/' AND b.kind IN ('macos_files_recent','macos_files_application')")?;
        related(db,&mut out,id,"Matching captured Trash path",
            "a.target=b.target AND b.kind='macos_files_trash' AND (a.size IS NULL OR a.size=b.size)")?;
    }
    if !out.links.is_empty() {
        out.details.push(
            "The full path agrees within this collection. Paths can be reused by different files."
                .into(),
        );
    }
    if matches!(kind.as_str(), "macos_files_trash" | "macos_files_putback" | "macos_files_index") {
        trash::review(db, id, &kind, &mut out)?;
    }
    Ok(Some(out))
}

//! Bounded match queries and per-lead review decisions. List views never load raw evidence.
use rusqlite::{functions::FunctionFlags, params, Connection};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

const PAGE_SIZE: usize = 25;
const SOURCE_CHARS: usize = 16_384;

#[derive(Deserialize, Default)]
pub struct Filter {
    pub search: String,
    pub severity: String,
    pub page: usize,
    #[serde(default)]
    pub engine: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub review: String,
}

#[derive(Serialize, Default)]
pub struct Counts {
    total: usize,
    levels: BTreeMap<String, usize>,
}

#[derive(Serialize)]
struct Match {
    id: i64,
    from_folder: bool,
    engine: String,
    rule_id: String,
    title: String,
    severity: String,
    target: String,
    source: String,
    supporting_events: usize,
    review: String,
    kev: Vec<String>,
}

#[derive(Serialize)]
pub struct Page {
    counts: Counts,
    total: usize,
    page: usize,
    page_size: usize,
    rows: Vec<Match>,
    engines: Vec<String>,
    sources: Vec<String>,
}

impl Page {
    pub fn enrich(&mut self, root: &Path) {
        if self.rows.is_empty() {
            return;
        }
        let Ok(catalog) = crate::updates::kev::load(root) else {
            return;
        };
        for row in &mut self.rows {
            row.kev = crate::updates::kev::matches(&catalog, &row.rule_id, &row.title);
        }
    }
}

#[derive(Serialize)]
pub struct Source {
    text: String,
    more: bool,
    details: Option<crate::match_details::Details>,
}

pub(crate) fn open(case_path: &str) -> Result<Option<Connection>, String> {
    let root = Path::new(case_path);
    if !root.join("case.json").is_file() {
        return Err("Open a valid VampHunt case first.".into());
    }
    if !crate::paths::case_database(root)?.is_file() {
        return Ok(None);
    }
    let db = crate::investigation::database(case_path)?;
    let exists: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='detection_leads')",
        [], |row| row.get(0),
    ).map_err(|e| e.to_string())?;
    Ok(exists.then_some(db))
}

fn counts(db: &Connection) -> rusqlite::Result<Counts> {
    let mut statement =
        db.prepare("SELECT severity,count(*) FROM detection_leads GROUP BY severity")?;
    let mut counts = Counts::default();
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let n: usize = row.get(1)?;
        counts.total += n;
        counts.levels.insert(row.get(0)?, n);
    }
    Ok(counts)
}

pub fn detection_counts(case_path: String) -> Result<Counts, String> {
    match open(&case_path)? {
        Some(db) => counts(&db).map_err(|e| e.to_string()),
        None => Ok(Counts::default()),
    }
}

pub fn detection_source(case_path: String, lead_id: i64, part: usize) -> Result<Source, String> {
    let db = open(&case_path)?.ok_or("The saved match is no longer available.")?;
    // Split by characters, not bytes, so a boundary cannot corrupt UTF-8.
    let start = part
        .checked_mul(SOURCE_CHARS)
        .and_then(|v| v.checked_add(1))
        .ok_or("Invalid source position.")?;
    // Read one bounded window for the structured view. Keep the raw source paged.
    let limit = if part == 0 {
        crate::match_details::MAX_CHARS
    } else {
        SOURCE_CHARS
    };
    let (mut text, engine, rule): (String, String, String) = db
        .query_row(
            "SELECT substr(raw,?2,?3),engine,rule_id FROM detection_leads WHERE id=?1",
            params![lead_id, start, limit + 1],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|e| format!("Could not read the saved match: {e}"))?;
    let details = if part == 0 {
        crate::match_details::parse(&engine, &rule, &text)
    } else {
        None
    };
    let boundary = text.char_indices().nth(SOURCE_CHARS);
    if let Some((end, _)) = boundary {
        text.truncate(end);
    }
    Ok(Source {
        text,
        more: boundary.is_some(),
        details,
    })
}

pub fn detection_page(
    case_path: String,
    filter: Filter,
    cancelled: Arc<AtomicBool>,
) -> Result<Page, String> {
    let Some(mut db) = open(&case_path)? else {
        return Ok(Page {
            counts: Counts::default(),
            total: 0,
            page: 0,
            page_size: PAGE_SIZE,
            rows: vec![],
            engines: vec![],
            sources: vec![],
        });
    };
    db.progress_handler(5_000, Some(move || cancelled.load(Ordering::Relaxed)));
    read_page(&mut db, filter).map_err(|e| e.to_string())
}

pub fn linked_events(case_path: String, lead_id: i64) -> Result<Vec<i64>, String> {
    let db = open(&case_path)?.ok_or("No matches available.")?;
    let mut stmt=db.prepare("SELECT event_id FROM detection_lead_events JOIN events ON events.id=event_id WHERE lead_id=?1 ORDER BY event_id LIMIT 2001").map_err(|e|e.to_string())?;
    let rows = stmt
        .query_map([lead_id], |r| r.get(0))
        .map_err(|e| e.to_string())?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|e| e.to_string())?;
    if rows.len() > 2000 {
        return Err("Open the linked events and select the ones that support the finding.".into());
    }
    Ok(rows)
}

pub fn review_lead(case_path: String, lead_id: i64, status: String) -> Result<(), String> {
    if !matches!(
        status.as_str(),
        "Unreviewed" | "Reviewed" | "False positive"
    ) {
        return Err("Choose a review status.".into());
    }
    let mut db = crate::findings::db(&case_path)?;
    let tx = db.transaction().map_err(|e| e.to_string())?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS lead_reviews(
        lead_id INTEGER PRIMARY KEY REFERENCES detection_leads(id) ON DELETE CASCADE,
        status TEXT NOT NULL,updated_utc TEXT NOT NULL);",
    )
    .map_err(|e| e.to_string())?;
    let n=tx.execute("INSERT OR REPLACE INTO lead_reviews(lead_id,status,updated_utc) SELECT id,?2,?3 FROM detection_leads WHERE id=?1",
        params![lead_id,status,chrono::Utc::now().to_rfc3339()]).map_err(|e|e.to_string())?;
    if n == 0 {
        return Err("The saved match is no longer available.".into());
    }
    tx.commit().map_err(|e| e.to_string())
}

fn read_page(connection: &mut Connection, filter: Filter) -> rusqlite::Result<Page> {
    // Counts and rows must represent the same snapshot, even during a scan.
    let db = connection.transaction()?;
    let counts = counts(&db)?;
    let severity = if filter.severity == "All" {
        ""
    } else {
        filter.severity.as_str()
    };
    let review = if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='lead_reviews')",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        "coalesce((SELECT status FROM lead_reviews WHERE lead_id=detection_leads.id),'Unreviewed')"
    } else {
        "'Unreviewed'"
    };
    let mut engines = std::collections::BTreeSet::new();
    let mut sources = std::collections::BTreeSet::new();
    {
        let mut q = db.prepare("SELECT DISTINCT engine,source FROM detection_leads")?;
        let mut items = q.query([])?;
        while let Some(r) = items.next()? {
            engines.insert(r.get::<_, String>(0)?);
            let source: String = r.get(1)?;
            sources.extend(
                source
                    .split(" | ")
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
            );
        }
    }
    let mut predicate = format!(
        "(?1='' OR severity=?1 COLLATE NOCASE) AND (?2='' OR engine=?2)
        AND (?3='' OR instr(' | '||source||' | ',' | '||?3||' | ')>0) AND (?4='' OR {review}=?4)"
    );
    let needle = filter.search.trim().to_lowercase();
    let unfiltered = needle.is_empty()
        && filter.engine.is_empty()
        && filter.source.is_empty()
        && filter.review.is_empty()
        && severity.is_empty();
    if !needle.is_empty() {
        db.create_scalar_function(
            "lead_contains",
            1,
            FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC,
            move |ctx| Ok(ctx.get::<String>(0)?.to_lowercase().contains(&needle)),
        )?;
        predicate.push_str(
            " AND lead_contains(title||' '||target||' '||engine||' '||rule_id||' '||source)",
        );
    }
    let total = if unfiltered {
        counts.total
    } else {
        db.query_row(
            &format!("SELECT count(*) FROM detection_leads WHERE {predicate}"),
            params![severity, filter.engine, filter.source, filter.review],
            |r| r.get(0),
        )?
    };
    let page = filter.page.min(total.saturating_sub(1) / PAGE_SIZE);
    let mut result = Page {
        counts,
        total,
        page,
        page_size: PAGE_SIZE,
        rows: vec![],
        engines: engines.into_iter().collect(),
        sources: sources.into_iter().collect(),
    };
    if total == 0 {
        return Ok(result);
    }

    // Sort IDs first. Fetch display columns and count links for this page only.
    let order = "CASE severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 1 ELSE 0 END DESC,created_utc DESC,id DESC";
    let sql = format!(
        "SELECT id,engine,rule_id,title,severity,target,source,
             (SELECT count(*) FROM detection_lead_events WHERE lead_id=detection_leads.id),{review}
         FROM detection_leads WHERE id IN (
             SELECT id FROM detection_leads WHERE {predicate} ORDER BY {order} LIMIT ?5 OFFSET ?6
         ) ORDER BY {order}"
    );
    let mut stmt = db.prepare(&sql)?;
    result.rows = stmt
        .query_map(
            params![
                severity,
                filter.engine,
                filter.source,
                filter.review,
                PAGE_SIZE,
                page * PAGE_SIZE
            ],
            |r| {
                let stored_id: String = r.get(2)?;
                let rule_id = crate::detections::folders::display_id(&stored_id);
                let source: String = r.get(6)?;
                Ok(Match {
                    id: r.get(0)?,
                    from_folder: rule_id != stored_id || source.contains(" | "),
                    engine: r.get(1)?,
                    rule_id: rule_id.to_owned(),
                    title: r.get(3)?,
                    severity: r.get(4)?,
                    target: r.get(5)?,
                    source,
                    supporting_events: r.get(7)?,
                    review: r.get(8)?,
                    kev: Vec::new(),
                })
            },
        )?
        .collect::<rusqlite::Result<_>>()?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn review_is_paged_searchable_and_separate_from_source_even_offline() {
        let root = std::env::temp_dir().join(format!(
            "vh-leads-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_micros()
        ));
        fs::create_dir_all(root.join("DATABASE")).unwrap();
        fs::write(root.join("case.json"), "{}").unwrap();
        let path = root.display().to_string();
        let page = |severity: &str, search: &str, page| {
            detection_page(
                path.clone(),
                Filter {
                    page,
                    search: search.into(),
                    severity: severity.into(),
                    ..Default::default()
                },
                Arc::new(AtomicBool::new(false)),
            )
            .unwrap()
        };
        assert_eq!(page("All", "", 0).total, 0);
        let db = Connection::open(root.join("DATABASE/vamphunt.db")).unwrap();
        assert_eq!(detection_counts(path.clone()).unwrap().total, 0);
        crate::detections::ensure_detection_schema(&db).unwrap();
        db.execute_batch("WITH RECURSIVE nums(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM nums WHERE n<2001)
            INSERT INTO detection_leads(id,engine,rule_id,title,severity,target,source,created_utc,raw)
            SELECT n,'Test','ID-'||n,'Sample',CASE WHEN n=10 THEN 'Critical' WHEN n%2=0 THEN 'Low' ELSE 'High' END,'path-'||n,'Rule set','2026-01-01','raw only' FROM nums;
            CREATE TABLE events(id INTEGER PRIMARY KEY);
            INSERT INTO events VALUES (77);
            INSERT INTO detection_lead_events VALUES (10,77);").unwrap();
        let raw = "Ж".repeat(SOURCE_CHARS - 1) + "🚀tail";
        db.execute(
            "UPDATE detection_leads SET raw=?1,title='Ünité 100%_done' WHERE id=10",
            [&raw],
        )
        .unwrap();
        drop(db);
        review_lead(path.clone(), 10, "False positive".into()).unwrap();
        let reviewed = detection_page(
            path.clone(),
            Filter {
                source: "Rule set".into(),
                engine: "Test".into(),
                review: "False positive".into(),
                ..Default::default()
            },
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        assert_eq!(linked_events(path.clone(), 10).unwrap(), vec![77]);
        assert_eq!(reviewed.total, 1);
        assert_eq!(reviewed.rows[0].id, 10);
        assert_eq!(reviewed.rows[0].review, "False positive");
        assert!(review_lead(path.clone(), 10, "bad".into()).is_err());
        let first = page("All", "", 0);
        assert_eq!((first.total, first.rows.len()), (2001, PAGE_SIZE));
        assert_eq!(first.counts.levels["High"], 1001);
        assert_eq!((first.rows[0].id, first.rows[0].supporting_events), (10, 1));
        assert_eq!(first.rows[1].id, 2001);
        assert!(!serde_json::to_string(&first).unwrap().contains("raw"));
        let next = page("All", "", 1);
        assert_eq!(next.rows[0].id, 1953);
        assert_eq!(page("All", "", usize::MAX).rows.len(), 1);
        assert_eq!(page("High", "path-2001 test id-2001 rule set", 0).total, 1);
        assert_eq!(page("Low", "path-2001", 0).total, 0);
        assert_eq!(page("critical", "unrelated", 0).counts.total, 2001);
        assert_eq!(page("Critical", " ünITÉ 100%_done ", 0).total, 1);
        assert_eq!(page("All", "raw only", 0).total, 0);
        let head = detection_source(path.clone(), 10, 0).unwrap();
        let tail = detection_source(path.clone(), 10, 1).unwrap();
        assert!(head.more && !tail.more);
        assert_eq!(head.text + &tail.text, raw);
        let raw=serde_json::json!({"description":"Long record","evidence":{"file_name":"a".repeat(SOURCE_CHARS)}}).to_string();
        let db = Connection::open(root.join("DATABASE/vamphunt.db")).unwrap();
        db.execute(
            "UPDATE detection_leads SET raw=?1,engine='VampHunt' WHERE id=10",
            [&raw],
        )
        .unwrap();
        drop(db);
        let first = detection_source(path.clone(), 10, 0).unwrap();
        let second = detection_source(path.clone(), 10, 1).unwrap();
        assert_eq!(first.details.unwrap().reason, "Long record");
        assert!(second.details.is_none());
        assert_eq!(first.text + &second.text, raw);
        assert!(detection_source(path.clone(), 9999, 0).is_err());
        assert!(detection_page(
            path.clone(),
            Filter::default(),
            Arc::new(AtomicBool::new(true))
        )
        .is_err());
        assert_eq!(page("All", "", 0).total, 2001);
        fs::remove_dir_all(root).unwrap();
    }
}

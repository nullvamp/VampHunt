//! Case helpers accept a view name and cursor, never SQL or a database path from the VM.
use super::*;
use crate::investigation::row_fields;
use rusqlite::{Connection, OpenFlags};
use std::collections::HashMap;

#[derive(Default)]
pub(super) struct Views {
    db: Option<Connection>,
    cursors: HashMap<String, (u64, i64)>,
    parser: Option<(String, Connection, StandardInfo)>,
}
fn source(case: &str, file: &str) -> Result<Connection> {
    let base = Path::new(case).canonicalize()?;
    let processed = base.join("PROCESSED").canonicalize()?;
    if !processed.starts_with(&base) {
        return Err("Invalid processed data folder.".into());
    }
    let path = Path::new(file);
    if !path.is_absolute()
        || file.starts_with(r"\\")
        || !path.starts_with(crate::paths::display(&processed))
        || path
            .components()
            .any(|c| c == std::path::Component::ParentDir)
    {
        return Err("Parser source is outside this case or has moved.".into());
    }
    let path = path.canonicalize()?;
    if !path.starts_with(&processed) {
        return Err("Invalid source path.".into());
    }
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN")?;
    db.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH, 2_000_000);
    Ok(db)
}
// Vamparser indexes file names and streams, but older databases lack an
// index on Standard Information. Build a compact, per-source row lookup once.
// Do not add indexes or write anything to the parser database itself.
#[derive(Default)]
struct StandardInfo(Option<HashMap<String, HashMap<i64, Vec<i64>>>>);
impl StandardInfo {
    fn attributes(&mut self, db: &Connection, volume: &str, id: i64) -> Result<Vec<Value>> {
        if self.0.is_none() {
            let mut map = HashMap::<String, HashMap<i64, Vec<i64>>>::new();
            let mut stmt = db.prepare(
                "SELECT volume_letter,record_number,rowid FROM mft_standard_info ORDER BY rowid",
            )?;
            let mut rows = stmt.query([])?;
            let mut cost = 0usize;
            while let Some(row) = rows.next()? {
                let key = row.get_ref(0)?.as_str()?;
                cost += key.len() + 96;
                if cost > 512_000_000 {
                    return Err("MFT lookup exceeds the reader memory limit.".into());
                }
                let records = map.entry(key.to_owned()).or_default();
                let attrs = records.entry(row.get(1)?).or_default();
                if attrs.len() >= 4096 {
                    return Err("Too many Standard Information attributes.".into());
                }
                attrs.push(row.get(2)?);
            }
            self.0 = Some(map);
        }
        let mut out = Vec::new();
        if let Some(ids) = self
            .0
            .as_ref()
            .and_then(|vols| vols.get(volume))
            .and_then(|ids| ids.get(&id))
        {
            let mut stmt=db.prepare_cached("SELECT * FROM mft_standard_info WHERE rowid=? AND record_number=? AND volume_letter=?")?;
            for &attr in ids {
                let fields = stmt.query_row(rusqlite::params![attr, id, volume], row_fields)?;
                out.push(serde_json::to_value(fields)?);
            }
        }
        Ok(out)
    }
}
fn original(db: &Connection, index: &mut StandardInfo, kind: &str, row: i64) -> Result<Value> {
    if kind == "registry" {
        return Ok(serde_json::to_value(db.query_row(
            "SELECT * FROM registry_values WHERE rowid=?",
            [row],
            row_fields,
        )?)?);
    }
    let mut fields = db.query_row("SELECT * FROM mft_records WHERE rowid=?", [row], row_fields)?;
    let id = fields
        .get("record_number")
        .and_then(Value::as_i64)
        .ok_or("Missing MFT record number.")?;
    let volume = fields
        .get("volume_letter")
        .and_then(Value::as_str)
        .ok_or("Missing MFT volume.")?
        .to_string();
    let records = |sql: &str| -> Result<Vec<Value>> {
        let mut stmt = db.prepare_cached(sql)?;
        let mut result = vec![];
        for record in stmt.query_map(rusqlite::params![id, volume], row_fields)? {
            result.push(serde_json::to_value(record?)?);
            if result.len() > 4096 {
                return Err("Too many attributes in this MFT record.".into());
            }
        }
        Ok(result)
    };
    let names = records(
        "SELECT * FROM mft_file_names WHERE record_number=? AND volume_letter=? ORDER BY rowid",
    )?;
    let si = index.attributes(db, &volume, id)?;
    let primary = names.iter().find(|n| n["is_primary"] == 1);
    for (prefix, attr) in [("SI", si.first()), ("FN", primary)] {
        for (key, label) in [
            ("created", "Created"),
            ("modified", "Modified"),
            ("accessed", "Accessed"),
            ("mft_modified", "RecordChanged"),
        ] {
            fields.insert(
                format!("{prefix}_{label}"),
                attr.map(|v| v[key].clone()).unwrap_or(Value::Null),
            );
        }
    }
    let zones = if db
        .prepare("SELECT zone_id FROM mft_zone_identifiers")
        .is_ok()
    {
        records("SELECT z.* FROM mft_data_attributes d JOIN mft_zone_identifiers z ON z.stream_rowid=d.rowid WHERE d.record_number=? AND d.volume_letter=? ORDER BY d.rowid")?
    } else {
        vec![]
    };
    fields.insert("FileNames".into(), Value::Array(names));
    fields.insert("StandardInformation".into(), Value::Array(si));
    fields.insert("ZoneIdentifiers".into(), Value::Array(zones));
    Ok(serde_json::to_value(fields)?)
}
impl Views {
    pub(super) fn page(&mut self, case: &str, kind: &str, offset: u64) -> Result<Value> {
        if self.db.is_none() {
            let db = crate::investigation::database(case)?;
            db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN")?;
            db.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH, 2_000_000);
            self.db = Some(db)
        }
        let db = self.db.as_ref().unwrap();
        let sql=match kind{
            "events"=>"SELECT * FROM events WHERE id>? ORDER BY id LIMIT 256 OFFSET ?",
            "matches"=>"SELECT * FROM detection_leads WHERE id>? ORDER BY id LIMIT 256 OFFSET ?",
            "connections"=>"SELECT * FROM relationships WHERE id>? ORDER BY id LIMIT 256 OFFSET ?",
            "registry"=>"SELECT id,source_database,source_sql_rowid FROM events WHERE id>? AND source_table='registry_values' ORDER BY id LIMIT 256 OFFSET ?",
            "mft"=>"SELECT id,source_database,source_sql_rowid FROM events WHERE id>? AND source_table='mft_records' ORDER BY id LIMIT 256 OFFSET ?",
            _=>return Err("Unknown case helper.".into())
        };
        let (before, skip) = match self.cursors.get(kind) {
            _ if offset == 0 => (0, 0),
            Some((pos, last)) if *pos == offset => (*last, 0),
            _ => (0, i64::try_from(offset)?),
        };
        let mut stmt = db.prepare_cached(sql)?;
        let mut result = vec![];
        let mut bytes = 0;
        let mut last = before;
        for item in stmt.query_map([before, skip], row_fields)? {
            let mut data = serde_json::to_value(item?)?;
            last = data["id"].as_i64().ok_or("Missing case ID.")?;
            if matches!(kind, "mft" | "registry") {
                let file = data["source_database"]
                    .as_str()
                    .ok_or("No parser source.")?;
                let row = data["source_sql_rowid"]
                    .as_i64()
                    .ok_or("Reparse this artifact to inspect its original fields.")?;
                if self.parser.as_ref().is_none_or(|p| p.0 != file) {
                    self.parser = Some((file.into(), source(case, file)?, StandardInfo::default()))
                }
                let (_, parser, index) = self.parser.as_mut().unwrap();
                let mut record = original(parser, index, kind, row)?;
                record["EventId"] = json!(last);
                record["SourceDatabase"] = json!(file);
                record["SourceRow"] = json!(row);
                data = record;
            }
            credits(&data, &mut bytes)?;
            result.push(data);
            if bytes >= 256_000 {
                break;
            }
        }
        self.cursors
            .insert(kind.into(), (offset + result.len() as u64, last));
        Ok(Value::Array(result))
    }
}
fn credits(row: &Value, bytes: &mut usize) -> Result<()> {
    *bytes += serde_json::to_vec(row)?.len();
    if *bytes > 3_000_000 {
        return Err("Oversized case row. Inspect the original in Event explorer.".into());
    }
    Ok(())
}

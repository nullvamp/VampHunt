//! Keep source timestamps intact. An integer sort key avoids mixing RFC 3339,
//! Windows UTC text and offsets, and retains all seven FILETIME digits.
use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use rusqlite::{functions::FunctionFlags, Connection};

fn parse(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    if s.len() == 10 {
        return NaiveDate::parse_from_str(s, "%Y-%m-%d")
            .ok()?
            .and_hms_opt(0, 0, 0)
            .map(|t| t.and_utc());
    }
    if let Ok(v) = DateTime::parse_from_rfc3339(s) {
        return Some(v.to_utc());
    }
    let plain = s.strip_suffix(" UTC").unwrap_or(s);
    let fmt = if plain.as_bytes().get(10) == Some(&b'T') {
        if plain.len() == 16 {
            "%Y-%m-%dT%H:%M"
        } else {
            "%Y-%m-%dT%H:%M:%S%.f"
        }
    } else if plain.len() == 16 {
        "%Y-%m-%d %H:%M"
    } else {
        "%Y-%m-%d %H:%M:%S%.f"
    };
    NaiveDateTime::parse_from_str(plain, fmt)
        .ok()
        .map(|v| v.and_utc())
}

fn ticks(s: &str) -> Option<i64> {
    let v = parse(s)?;
    Some(v.timestamp() * 10_000_000 + i64::from(v.timestamp_subsec_nanos() / 100))
}

pub(crate) fn bound(value: &str, end: bool) -> Result<i64, String> {
    let value = value.trim();
    let mut at = ticks(value).ok_or_else(|| "Choose a valid UTC date and time.".to_string())?;
    if end {
        // The date controls are minute-granular. Include the full last minute.
        at += match value.len() {
            10 => 864_000_000_000 - 1,
            16 => 600_000_000 - 1,
            19 => 10_000_000 - 1,
            _ => 0,
        };
    }
    Ok(at)
}

pub(crate) fn register(db: &Connection) -> Result<(), String> {
    let flags = FunctionFlags::SQLITE_UTF8
        | FunctionFlags::SQLITE_DETERMINISTIC
        | FunctionFlags::SQLITE_INNOCUOUS;
    db.create_scalar_function("vh_ticks", 1, flags, |ctx| {
        Ok(ctx.get_raw(0).as_str().ok().and_then(ticks))
    })
    .map_err(|e| e.to_string())?;
    db.create_scalar_function("vh_utc", 1, flags, |ctx| {
        Ok(ctx
            .get_raw(0)
            .as_str()
            .ok()
            .and_then(parse)
            .map(|v| v.format("%Y-%m-%d %H:%M:%S%.9f UTC").to_string()))
    })
    .map_err(|e| e.to_string())
}

// A read never requires a writable case. Old databases use the exact same
// comparison until the next normalization transaction builds the index.
pub(crate) fn column(db: &Connection) -> &'static str {
    if db.prepare("SELECT utc_ticks FROM events LIMIT 0").is_ok() {
        "utc_ticks"
    } else {
        "vh_ticks(timestamp_utc)"
    }
}

pub(crate) fn index(db: &Connection) -> Result<(), String> {
    if column(db) != "utc_ticks" {
        db.execute_batch(
            "ALTER TABLE events ADD COLUMN utc_ticks INTEGER;
            UPDATE events SET utc_ticks=vh_ticks(timestamp_utc) WHERE timestamp_utc IS NOT NULL;",
        )
        .map_err(|e| e.to_string())?;
    }
    db.execute_batch("CREATE INDEX IF NOT EXISTS idx_events_ticks ON events(utc_ticks);")
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn clocks_offsets_and_last_minute() {
        assert_eq!(
            ticks("2026-01-01 00:00:00.1234567 UTC"),
            ticks("2026-01-01T03:00:00.1234567+03:00")
        );
        assert_eq!(ticks("1969-12-31 23:59:59.9999999 UTC"), Some(-1));
        assert_eq!(
            bound("2026-01-01T12:20", true).ok(),
            ticks("2026-01-01 12:20:59.9999999 UTC")
        );
        assert!(bound("2026-02-31T12:20", false).is_err());
    }
}

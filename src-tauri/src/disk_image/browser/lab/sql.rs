use super::{Result, Table};
use rusqlite::{
    hooks::{AuthAction, AuthContext, Authorization},
    limits::Limit,
    types::ValueRef,
};
use std::time::{Duration, Instant};
pub(super) fn run(case: &str, code: &str) -> Result<Table> {
    let sql = code.trim().trim_end_matches(';');
    if sql.contains(';')
        || !sql
            .split_whitespace()
            .next()
            .is_some_and(|x| x.eq_ignore_ascii_case("select") || x.eq_ignore_ascii_case("with"))
    {
        return Err("Run one SELECT statement against events, entities or relationships.".into());
    }
    let db = crate::investigation::database(case)?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
    db.set_limit(Limit::SQLITE_LIMIT_LENGTH, 1_000_000);
    db.set_limit(Limit::SQLITE_LIMIT_COLUMN, 48);
    db.set_limit(Limit::SQLITE_LIMIT_EXPR_DEPTH, 64);
    db.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0);
    db.set_limit(Limit::SQLITE_LIMIT_VDBE_OP, 50_000);
    db.set_limit(Limit::SQLITE_LIMIT_LIKE_PATTERN_LENGTH, 1024);
    db.set_limit(Limit::SQLITE_LIMIT_VARIABLE_NUMBER, 0);
    let start = Instant::now();
    db.progress_handler(
        10000,
        Some(move || start.elapsed() > Duration::from_secs(45)),
    );
    db.authorizer(Some(|ctx: AuthContext<'_>| {
        let allowed = match ctx.action {
            AuthAction::Select => true,
            AuthAction::Read { table_name, .. } => {
                matches!(table_name, "events" | "entities" | "relationships")
            }
            AuthAction::Function { function_name } => matches!(
                function_name.to_ascii_lowercase().as_str(),
                "count"
                    | "min"
                    | "max"
                    | "avg"
                    | "sum"
                    | "total"
                    | "lower"
                    | "upper"
                    | "length"
                    | "trim"
                    | "like"
                    | "glob"
                    | "substr"
                    | "instr"
                    | "coalesce"
                    | "ifnull"
                    | "nullif"
                    | "abs"
                    | "round"
                    | "date"
                    | "time"
                    | "strftime"
                    | "datetime"
                    | "vh_ticks"
            ),
            _ => false,
        };
        if allowed && ctx.accessor.is_none() {
            Authorization::Allow
        } else {
            Authorization::Deny
        }
    }));
    let mut stmt = db.prepare(sql)?;
    if !stmt.readonly() || stmt.column_count() == 0 {
        return Err("Only read-only queries can run.".into());
    }
    let columns = stmt
        .column_names()
        .iter()
        .map(|c| c.to_string())
        .collect::<Vec<_>>();
    let mut result = Table {
        columns,
        ..Default::default()
    };
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        result.matched += 1;
        let mut cells = vec![];
        for k in 0..result.columns.len() {
            cells.push(match row.get_ref(k)? {
                ValueRef::Text(t) => String::from_utf8_lossy(t).into_owned(),
                ValueRef::Null => "NULL".to_owned(),
                ValueRef::Integer(n) => n.to_string(),
                ValueRef::Real(n) => n.to_string(),
                ValueRef::Blob(b) => format!("{} binary bytes", b.len()),
            });
        }
        if !result.push(cells)? {
            result.more = true;
            break;
        }
    }
    result.total = result.matched;
    Ok(result)
}

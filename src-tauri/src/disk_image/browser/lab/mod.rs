//! Custom code is accepted only by the disposable guest. SQL uses the existing
//! read-only case connection in the separate reader.
mod bridge;
mod case;
pub(crate) mod history;
mod layout;
pub(crate) mod runtime;
mod scan;
mod sql;
mod terminal;

#[tauri::command]
pub(crate) async fn lab_layout(probe: layout::Probe) -> Response {
    tauri::async_runtime::spawn_blocking(move || {
        let worker = Arc::new(Worker::with_flag(FLAG).map_err(|e| e.to_string())?);
        let input = serde_json::to_vec(&json!({"probe":probe})).map_err(|e| e.to_string())?;
        let (tx, rx) = std::sync::mpsc::channel();
        let reader = worker.clone();
        std::thread::spawn(move || {
            let _ = tx.send(reader.exchange(&input));
        });
        match rx.recv_timeout(Duration::from_secs(90)) {
            Ok(reply) => reply.map_err(|e| e.to_string())?,
            Err(_) => {
                worker.stop();
                Err("The evidence took too long to open. Check the source and retry.".into())
            }
        }
    })
    .await
    .map_err(|e| e.to_string())?
}
#[tauri::command]
pub(crate) async fn close_terminal(
    session: String,
    console: tauri::State<'_, Console>,
) -> std::result::Result<(), String> {
    let state = console.inner().clone();
    tauri::async_runtime::spawn_blocking(move || state.close(&session, None))
        .await
        .map_err(|e| e.to_string())
}
use super::{Image, Response, Result, Worker};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    io::{self, BufRead, Read, Write},
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
pub(crate) use terminal::Console;
const FLAG: &str = "--script-lab-reader";
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Debug)]
#[serde(rename_all = "lowercase")]
enum Language {
    PowerShell,
    Bash,
    Zsh,
    Python,
    Sql,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Job {
    case: String,
    source: String,
    volume: Option<usize>,
    volume_folder: Option<String>,
    selection: Option<String>,
    language: Language,
    code: String,
    #[serde(default)]
    mount: Option<Mount>,
    #[serde(default)]
    terminal: Option<String>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
struct Mount {
    root: String,
    #[serde(default)]
    start: Vec<String>,
    drive: String,
    system: String,
    #[serde(default)]
    siblings: std::collections::BTreeMap<String, String>,
}
impl Mount {
    fn validate(&self) -> Result<()> {
        let valid = |s: &str| s.len() == 1 && s.as_bytes()[0].is_ascii_uppercase();
        let path = |s: &str| {
            s.is_empty()
                || (s.len() <= 1024
                    && s.split('/').count() <= 5
                    && s.split('/').all(|p| {
                        !matches!(p, "" | "." | "..")
                            && !p.contains(['\0', '\\', ':'])
                            && p.len() <= 255
                    }))
        };
        if !valid(&self.drive)
            || !path(&self.root)
            || self.start.len() > 128
            || self.start.iter().any(|s| {
                matches!(s.as_str(), "" | "." | "..")
                    || s.len() > 255
                    || s.contains(['/', '\\', ':'])
                    || s.chars().any(char::is_control)
            })
            || !matches!(
                self.system.as_str(),
                "Windows" | "Linux" | "macOS" | "Unknown"
            )
            || self.siblings.iter().any(|(k, v)| {
                let clean = |s: &str| s.trim_end_matches('$').to_ascii_uppercase();
                let (name, parent) = self
                    .root
                    .rsplit_once('/')
                    .map_or((self.root.as_str(), ""), |(p, n)| (n, p));
                let (other, directory) =
                    v.rsplit_once('/').map_or((v.as_str(), ""), |(p, n)| (n, p));
                !valid(k)
                    || !path(v)
                    || k == &self.drive
                    || v == &self.root
                    || !valid(&clean(name))
                    || clean(other) != *k
                    || parent != directory
            })
        {
            return Err("Choose a valid evidence root and drive letter.".into());
        }
        Ok(())
    }
}
#[derive(Default, Serialize)]
struct Table {
    cwd: Option<String>,
    ended: bool,
    columns: Vec<String>,
    rows: Vec<Vec<String>>,
    checked: usize,
    matched: usize,
    total: usize,
    skipped: usize,
    excluded: usize,
    more: bool,
    warnings: Vec<String>,
    exclusions: Vec<String>,
    access_log: Option<String>,
    access_error: Option<String>,
    error: Option<String>,
    diagnostics: Option<String>,
    time_notice: Option<String>,
    #[serde(skip)]
    bytes: usize,
}
impl Table {
    fn push(&mut self, row: Vec<String>) -> Result<bool> {
        self.bytes += serde_json::to_vec(&row)?.len() + 1;
        if self.rows.len() >= 2000 || self.bytes > 2_500_000 {
            if self.rows.is_empty() {
                return Err("One row exceeds the output limit. Select fewer columns.".into());
            }
            return Ok(false);
        }
        self.rows.push(row);
        Ok(true)
    }
}
fn execute(job: Job) -> Result<Value> {
    if job.code.len() > 262144 {
        return Err("Script exceeds 256 KiB.".into());
    }
    if let Some(m) = &job.mount {
        m.validate()?;
    }
    let mut table = if job.language == Language::Sql {
        sql::run(&job.case, &job.code)?
    } else {
        bridge::run(&job)?
    };
    table.more |= table.rows.len() < table.total;
    Ok(serde_json::to_value(table)?)
}

#[cfg(test)]
mod tests;

pub(crate) fn worker_requested() -> bool {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--verify-script-lab")) {
        if let Err(e) = runtime::verify_release() {
            eprintln!("{e}");
            std::process::exit(1);
        }
        return true;
    }
    if std::env::args_os().nth(1).as_deref() != Some(std::ffi::OsStr::new(FLAG)) {
        return false;
    }
    let mut line = Vec::new();
    if io::stdin()
        .lock()
        .take(2 * 1024 * 1024)
        .read_until(b'\n', &mut line)
        .is_err()
        || line.last() != Some(&b'\n')
    {
        return true;
    }
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut input = io::stdin().lock();
        loop {
            let mut next = vec![];
            if input
                .by_ref()
                .take(2 * 1024 * 1024)
                .read_until(b'\n', &mut next)
                .is_err()
                || next.last() != Some(&b'\n')
                || tx.send(next).is_err()
            {
                std::process::exit(1)
            }
        }
    });
    let response: Response = (|| -> Result<Value> {
        let payload: Value = serde_json::from_slice(&line)?;
        if let Some(layout) = payload.get("probe") {
            return layout::inspect(serde_json::from_value(layout.clone())?);
        }
        let j = serde_json::from_value::<Job>(payload)?;
        if j.terminal.is_some() {
            terminal::serve(j, rx)?;
            std::process::exit(0)
        }
        execute(j)
    })()
    .map_err(|e| e.to_string());
    let mut out = io::stdout().lock();
    let _ = serde_json::to_writer(&mut out, &response);
    let _ = out.write_all(b"\n");
    let _ = out.flush();
    true
}

#[derive(Default, Clone)]
pub(crate) struct Running(Arc<Mutex<Option<(String, Arc<Worker>)>>>);
impl Running {
    fn cancel(&self, id: &str) -> bool {
        let taken = self.0.lock().ok().and_then(|mut active| {
            if active.as_ref().is_some_and(|(run, _)| run == id) {
                active.take()
            } else {
                None
            }
        });
        if let Some((_, w)) = taken {
            w.stop();
            true
        } else {
            false
        }
    }
}
#[tauri::command]
pub(crate) async fn stop_lab(
    run: String,
    running: tauri::State<'_, Running>,
) -> std::result::Result<bool, String> {
    let state = running.inner().clone();
    tauri::async_runtime::spawn_blocking(move || state.cancel(&run))
        .await
        .map_err(|e| e.to_string())
}
#[tauri::command]
pub(crate) async fn run_lab(
    run: String,
    job: Job,
    running: tauri::State<'_, Running>,
    console: tauri::State<'_, Console>,
) -> Response {
    if run.len() > 64
        || run.is_empty()
        || job.code.is_empty()
        || job.code.len() > 262144
        || job.source.len() > 262144
        || job.case.len() > 262144
    {
        return Err("Invalid script or path. Scripts are limited to 256 KiB.".into());
    }
    let console = console.inner().clone();
    let data = serde_json::to_vec(&job).map_err(|e| e.to_string())?;
    if data.len() > 2_000_000 {
        return Err("Script request too large.".into());
    }
    let state = running.inner().clone();
    let worker = {
        let mut active = state.0.lock().map_err(|e| e.to_string())?;
        if active.is_some() {
            return Err("A script is already running.".into());
        }
        let w = console.acquire(&job).map_err(|e| e.to_string())?;
        *active = Some((run.clone(), w.clone()));
        w
    };
    let start = Instant::now();
    let started = Utc::now().to_rfc3339();
    let alarm = Arc::downgrade(&worker);
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        if matches!(
            rx.recv_timeout(Duration::from_secs(1800)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ) {
            if let Some(w) = alarm.upgrade() {
                w.stop()
            }
        }
    });
    tauri::async_runtime::spawn_blocking(move || {
        let reply = worker.exchange(&data);
        let _ = tx.send(());
        let finished = state.0.lock().ok().is_some_and(|mut current| {
            if current
                .as_ref()
                .is_some_and(|(_, w)| Arc::ptr_eq(w, &worker))
            {
                current.take();
                true
            } else {
                false
            }
        });
        let answer = if !finished {
            Err("Stopped by analyst.".into())
        } else {
            reply.unwrap_or_else(|_| {
                Err(if start.elapsed().as_secs() >= 1800 {
                    "Stopped after 30 minutes. Narrow the search."
                } else {
                    if job.terminal.is_some() {
                        "The terminal disconnected. Sessions close after 30 minutes of inactivity."
                    } else {
                        "The reader stopped before returning results."
                    }
                }
                .into())
            })
        };
        console.complete(
            &job,
            &worker,
            finished && answer.as_ref().is_ok_and(|v| v["ended"] != true),
        );
        let mut record = history::record(&job, started, start.elapsed(), &answer);
        if let Err(e) = history::save(&job, &record) {
            record["save_error"] = json!(e.to_string())
        }
        Ok(json!({"result":answer.ok(),"entry":record}))
    })
    .await
    .map_err(|e| e.to_string())?
}

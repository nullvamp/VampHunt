use super::*;
use std::sync::mpsc::Receiver;

#[derive(Default, Clone)]
pub(crate) struct Console(Arc<Mutex<Option<Session>>>);
struct Session {
    id: String,
    scope: Value,
    worker: Arc<Worker>,
}
pub(super) fn scope(j: &Job) -> Value {
    json!([
        j.terminal,
        j.case,
        j.source,
        j.volume,
        j.volume_folder,
        j.selection,
        j.language,
        j.mount
    ])
}
impl Console {
    pub(super) fn close(&self, id: &str, expected: Option<&Arc<Worker>>) {
        let removed = self.0.lock().ok().and_then(|mut slot| {
            if slot
                .as_ref()
                .is_some_and(|s| s.id == id && expected.is_none_or(|w| Arc::ptr_eq(w, &s.worker)))
            {
                slot.take()
            } else {
                None
            }
        });
        if let Some(s) = removed {
            s.worker.stop()
        }
    }
    pub(super) fn acquire(&self, job: &Job) -> Result<Arc<Worker>> {
        let Some(id) = &job.terminal else {
            return Ok(Arc::new(Worker::with_flag(FLAG)?));
        };
        if uuid::Uuid::parse_str(id).is_err()
            || !matches!(
                job.language,
                Language::PowerShell | Language::Bash | Language::Zsh
            )
        {
            return Err("Invalid terminal session.".into());
        }
        let mut slot = self.0.lock().map_err(|_| "Terminal unavailable.")?;
        if let Some(s) = slot.as_mut() {
            if s.id == *id {
                if s.scope != scope(job) {
                    return Err("Source changed. Reset the terminal.".into());
                }
                return Ok(s.worker.clone());
            }
        }
        if let Some(old) = slot.take() {
            old.worker.stop()
        }
        let worker = Arc::new(Worker::with_flag(FLAG)?);
        *slot = Some(Session {
            id: id.clone(),
            scope: scope(job),
            worker: worker.clone(),
        });
        Ok(worker)
    }
    pub(super) fn complete(&self, job: &Job, w: &Arc<Worker>, keep: bool) {
        let Some(id) = &job.terminal else { return };
        if !keep {
            self.close(id, Some(w));
        }
    }
}

pub(super) fn serve(mut job: Job, rx: Receiver<Vec<u8>>) -> Result<()> {
    if !matches!(
        job.language,
        Language::Bash | Language::Zsh | Language::PowerShell
    ) || job.mount.is_none()
    {
        return Err("Choose a shell and an evidence root.".into());
    }
    let mut session = bridge::Session::new(&job)?;
    let identity = scope(&job);
    loop {
        if scope(&job) != identity || job.code.is_empty() || job.code.len() > 262144 {
            return Err("Terminal context changed. Start a new session.".into());
        }
        let result = session.command(&job)?;
        let ended = result.ended;
        let answer: Response = Ok(serde_json::to_value(result)?);
        {
            let mut out = io::stdout().lock();
            serde_json::to_writer(&mut out, &answer)?;
            out.write_all(b"\n")?;
            out.flush()?;
        }
        if ended {
            return Ok(());
        }
        let Ok(next) = rx.recv_timeout(Duration::from_secs(1800)) else {
            return Ok(());
        };
        job = serde_json::from_slice(&next)?;
    }
}

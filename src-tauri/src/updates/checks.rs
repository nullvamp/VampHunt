//! Only the schedule is persisted. Download addresses and hashes must come
//! from a live, verified GitHub connection in this process.
use super::*;
use ureq::http::HeaderMap;

const MINUTE: i64 = 60_000;
const COOLDOWN: i64 = 15 * MINUTE;

#[derive(Debug)]
pub(super) enum Failure {
    Limited(i64),
    Other(String),
}

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self::Other(message)
    }
}

pub(super) fn rate_limit(status: u16, headers: &HeaderMap, body: &str, now: i64) -> Option<i64> {
    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    let exhausted = header("x-ratelimit-remaining") == Some("0");
    let retry = header("retry-after");
    if status != 429
        && !(status == 403
            && (exhausted || retry.is_some() || body.to_ascii_lowercase().contains("rate limit")))
    {
        return None;
    }
    let reset = if exhausted {
        header("x-ratelimit-reset")
            .and_then(|v| v.parse::<i64>().ok())
            .and_then(|v| v.checked_mul(1000))
    } else {
        None
    };
    let after = retry.and_then(|v| {
        v.parse::<i64>()
            .ok()
            .and_then(|s| s.checked_mul(1000))
            .and_then(|ms| now.checked_add(ms))
            .or_else(|| {
                chrono::DateTime::parse_from_rfc2822(v)
                    .ok()
                    .map(|d| d.timestamp_millis())
            })
    });
    let until = reset
        .max(after)
        .filter(|t| *t > now)
        .unwrap_or(now + MINUTE);
    Some(until.saturating_add(1000))
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Schedule {
    pub(super) checked_at: i64,
    pub(super) next_check: i64,
    pub(super) limits: u8,
}

#[derive(Default)]
pub(super) struct Catalog {
    pub(super) schedule: Schedule,
    pub(super) errors: BTreeMap<String, String>,
    pub(super) remotes: BTreeMap<String, Remote>,
}

impl Catalog {
    fn load(&mut self, file: &fs::File, now: i64) {
        if let Ok(saved) = serde_json::from_reader::<_, Schedule>(file.take(1024)) {
            if saved.next_check > self.schedule.next_check
                && saved.next_check <= now + 7 * 24 * 60 * MINUTE
            {
                if saved.checked_at != self.schedule.checked_at {
                    self.remotes.clear();
                    self.errors.clear();
                }
                self.schedule = saved;
            }
        }
    }

    fn check(
        &mut self,
        now: i64,
        lookup: impl Fn(&Feed) -> std::result::Result<Remote, Failure> + Sync,
    ) {
        use rayon::prelude::*;
        if self.schedule.next_check > now {
            return;
        }
        // Ask about the app first. A depleted IP budget should cost one
        // request, and no more batches start after a rate-limit response.
        let mut errors = BTreeMap::new();
        let mut fresh = BTreeMap::new();
        let mut remaining = FEEDS;
        let mut size = 1;
        while !remaining.is_empty() {
            let (batch, rest) = remaining.split_at(size.min(remaining.len()));
            let results = batch
                .par_iter()
                .map(|f| (f.id, lookup(f)))
                .collect::<Vec<_>>();
            let mut limited = None;
            for (id, result) in results {
                match result {
                    Ok(remote) => {
                        fresh.insert(id.to_owned(), remote);
                    }
                    Err(Failure::Other(message)) => {
                        errors.insert(id.to_owned(), message);
                    }
                    Err(Failure::Limited(until)) => limited = limited.max(Some(until)),
                }
            }
            if let Some(until) = limited {
                let s = &mut self.schedule;
                s.limits = s.limits.saturating_add(1);
                // Keep the last complete catalog, including its check time.
                let backoff = MINUTE * (1 << (s.limits - 1).min(6));
                s.next_check = until.max(now + backoff);
                self.errors.clear();
                return;
            }
            remaining = rest;
            size = 4;
        }
        self.schedule = Schedule {
            checked_at: now,
            next_check: now + COOLDOWN,
            limits: 0,
        };
        self.remotes = fresh;
        self.errors = errors;
    }
}

static CATALOG: LazyLock<Mutex<Catalog>> = LazyLock::new(Default::default);

pub(super) fn remote(id: &str) -> Result<Remote> {
    CATALOG
        .lock()
        .map_err(err)?
        .remotes
        .get(id)
        .cloned()
        .ok_or_else(|| "Check for updates again.".into())
}

pub(super) fn run(root: &Path, directory: Option<&Path>, refresh: bool) -> Result<Value> {
    let _busy = if refresh {
        Some(
            BUSY.try_lock()
                .map_err(|_| "An update is already in progress.")?,
        )
    } else {
        None
    };
    let mut catalog = CATALOG.lock().map_err(err)?;
    let now = Utc::now().timestamp_millis();
    // Share the cooldown across portable copies and simultaneous windows.
    let mut file = directory.and_then(|dir| {
        fs::create_dir_all(dir).ok()?;
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("update-schedule.json"))
            .ok()
    });
    if let Some(f) = &file {
        f.try_lock()
            .map_err(|_| "Another copy of VampHunt is checking for updates.")?;
        catalog.load(f, now);
    }
    if refresh && now >= catalog.schedule.next_check {
        catalog.check(now, lookup);
        if catalog.schedule.limits == 0 {
            catalog.schedule.checked_at = Utc::now().timestamp_millis();
            catalog.schedule.next_check = catalog.schedule.checked_at + COOLDOWN;
        }
        if let Some(f) = &mut file {
            use std::io::Seek;
            let save = || -> std::io::Result<()> {
                f.rewind()?;
                f.set_len(0)?;
                serde_json::to_writer(f, &catalog.schedule)?;
                Ok(())
            };
            // A read-only cache still has the in-memory and WebView guards.
            let _ = save();
        }
    }
    inventory(root, &catalog)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    #[test]
    fn rate_limits_use_server_deadlines_but_access_errors_stay_local() {
        let mut headers = HeaderMap::new();
        assert_eq!(rate_limit(403, &headers, "Access denied", 0), None);
        assert_eq!(
            rate_limit(403, &headers, "secondary rate limit", 0),
            Some(61_000)
        );
        assert_eq!(rate_limit(429, &headers, "", 0), Some(61_000));
        headers.insert("x-ratelimit-reset", "720".parse().unwrap());
        headers.insert("x-ratelimit-remaining", "12".parse().unwrap());
        assert_eq!(rate_limit(403, &headers, "Forbidden", 0), None);
        headers.insert("retry-after", "120".parse().unwrap());
        assert_eq!(rate_limit(429, &headers, "", 5_000), Some(126_000));
        headers.insert("x-ratelimit-remaining", "0".parse().unwrap());
        assert_eq!(rate_limit(403, &headers, "", 5_000), Some(721_000));
        assert_eq!(rate_limit(429, &headers, "", 700_000), Some(821_000));
        assert_eq!(rate_limit(404, &headers, "", 0), None);
    }

    #[test]
    fn repeated_checks_and_restart_reuse_the_full_fifteen_minute_window() {
        let mut catalog = Catalog::default();
        let calls = AtomicUsize::new(0);
        let fetch = |_: &Feed| {
            calls.fetch_add(1, Relaxed);
            Ok(Remote::default())
        };
        for ms in 0..200 {
            catalog.check(1000 + ms, fetch);
        }
        assert_eq!(calls.load(Relaxed), FEEDS.len());
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("schedule.json");
        fs::write(&path, serde_json::to_vec(&catalog.schedule).unwrap()).unwrap();
        let mut reopened = Catalog::default();
        reopened.load(&fs::File::open(path).unwrap(), 1001);
        reopened.check(1000 + COOLDOWN - 1, fetch);
        assert_eq!(calls.load(Relaxed), FEEDS.len());
        assert!(reopened.remotes.is_empty());
        reopened.check(1000 + COOLDOWN, fetch);
        assert_eq!(calls.load(Relaxed), FEEDS.len() * 2);
    }

    #[test]
    fn partial_limit_does_not_erase_prior_results_and_recovers_after_reset() {
        let mut catalog = Catalog::default();
        let ok = |_: &Feed| {
            Ok(Remote {
                version: "saved".into(),
                ..Default::default()
            })
        };
        catalog.check(1000, ok);
        let start = 1000 + COOLDOWN;
        let reset = start + 10 * MINUTE;
        let calls = AtomicUsize::new(0);
        catalog.check(start, |f| {
            calls.fetch_add(1, Relaxed);
            if f.id == "elastic" {
                Err(Failure::Limited(reset))
            } else {
                Ok(Remote::default())
            }
        });
        assert_eq!(calls.load(Relaxed), 5);
        assert_eq!(catalog.schedule.checked_at, 1000);
        assert_eq!(catalog.schedule.next_check, reset);
        assert!(catalog.errors.is_empty());
        assert!(catalog.remotes.values().all(|r| r.version == "saved"));
        catalog.check(reset - 1, |_| panic!("early retry"));
        catalog.check(reset, |_| {
            calls.fetch_add(1, Relaxed);
            Err(Failure::Limited(reset + MINUTE))
        });
        assert_eq!(calls.load(Relaxed), 6);
        assert_eq!(catalog.schedule.limits, 2);
        assert_eq!(catalog.schedule.next_check, reset + 2 * MINUTE);
        catalog.check(reset + 2 * MINUTE, ok);
        assert_eq!(catalog.schedule.limits, 0);
        assert_eq!(catalog.remotes.len(), FEEDS.len());
    }
}

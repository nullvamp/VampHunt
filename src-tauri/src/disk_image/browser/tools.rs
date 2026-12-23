use super::*;
use std::{
    collections::HashSet,
    time::{Duration, Instant},
};
use tauri_plugin_dialog::DialogExt;

struct Folder {
    volume: usize,
    trail: Vec<usize>,
    names: Vec<String>,
}

// Run short batches in an independent cursor so cancelling a search does
// not invalidate the open folder or prevent the analyst from reading a file.
pub(super) struct Search {
    query: String,
    pending: Vec<Folder>,
    visited: HashSet<(usize, u64)>,
    checked: usize,
    skipped: usize,
    dir: Option<Directory>,
    cursor: usize,
    found: usize,
}
impl Search {
    pub(super) fn new(disk: &Disk, query: &str) -> Result<Self> {
        let query = query.trim().to_lowercase();
        if query.is_empty() || query.len() > 1024 {
            return Err("Enter a file or folder name.".into());
        }
        let pending = disk
            .volumes
            .iter()
            .enumerate()
            .rev()
            .filter(|(_, v)| v.issue.is_none())
            .map(|(volume, _)| Folder {
                volume,
                trail: vec![],
                names: vec![],
            })
            .collect();
        Ok(Self {
            query,
            pending,
            visited: HashSet::new(),
            checked: 0,
            skipped: 0,
            dir: None,
            cursor: 0,
            found: 0,
        })
    }
    pub(super) fn step(&mut self, disk: &Disk) -> Result<Value> {
        let start = Instant::now();
        let mut hits = Vec::new();
        let mut bytes = 0;
        while let Some(folder) = self.pending.pop() {
            if self.dir.as_ref().map(|d| d.volume) != Some(folder.volume) {
                self.dir = Directory::open(disk, folder.volume).ok();
            }
            let Some(dir) = self.dir.as_mut() else {
                self.skipped += 1;
                continue;
            };
            if dir.load(&folder.trail).is_err() {
                self.skipped += 1;
                continue;
            }
            let mut n = self.cursor;
            while n < dir.listing.names.len() {
                let item = &dir.listing.names[n];
                n += 1;
                self.checked += 1;
                if item.key.contains(&self.query) {
                    let hit = json!({"volume":folder.volume,"trail":folder.trail,"folders":folder.names,
                        "index":item.index,"name":item.name,"deleted":item.deleted});
                    bytes += hit.to_string().len();
                    hits.push(hit);
                    self.found += 1;
                }
                if item.directory && !item.deleted {
                    if folder.trail.len() >= 64 || self.pending.len() >= 50_000 {
                        self.skipped += 1;
                    } else if let Ok(info) = dir.info(item.index) {
                        if info.kind == 2 && self.visited.insert((folder.volume, info.record)) {
                            let mut trail = folder.trail.clone();
                            trail.push(item.index);
                            let mut names = folder.names.clone();
                            names.push(item.name.clone());
                            self.pending.push(Folder {
                                volume: folder.volume,
                                trail,
                                names,
                            });
                        }
                    } else {
                        self.skipped += 1;
                    }
                }
                if self.found >= 250
                    || bytes > 512 * 1024
                    || start.elapsed() > Duration::from_millis(100)
                {
                    break;
                }
            }
            self.cursor = 0;
            if n < dir.listing.names.len() {
                self.cursor = n;
                self.pending.push(folder);
            }
            if self.found >= 250
                || bytes > 512 * 1024
                || start.elapsed() > Duration::from_millis(100)
            {
                break;
            }
        }
        let limited = self.found >= 250 && !self.pending.is_empty();
        Ok(
            json!({"hits":hits,"checked":self.checked,"skipped":self.skipped,"limited":limited,
            "done":self.pending.is_empty()||limited}),
        )
    }
}

#[derive(Deserialize)]
pub(crate) struct FileSelection {
    volume: usize,
    trail: Vec<usize>,
    index: usize,
    stream: Option<u16>,
    name: String,
}

fn save(worker: &Worker, file: FileSelection, path: &Path) -> Result<Value> {
    save_to(file, path, |request| {
        Ok(worker.exchange(&serde_json::to_vec(&request)?)??)
    })
}
fn save_to(
    file: FileSelection,
    path: &Path,
    mut fetch: impl FnMut(Value) -> Result<Value>,
) -> Result<Value> {
    let parent = path.parent().ok_or("Choose a local folder.")?;
    if !path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(super::super::extract::safe_name)
    {
        return Err("Choose a valid file name.".into());
    }
    if path.exists() {
        return Err("Choose a new name. Existing files are never replaced.".into());
    }
    let mut output = tempfile::NamedTempFile::new_in(parent)?;
    let mut hash = Sha256::new();
    let mut offset = 0;
    loop {
        let request = json!({"action":"copy","volume":file.volume,"trail":file.trail,
            "index":file.index,"stream":file.stream,"offset":offset});
        let response = fetch(request)?;
        let size = response["size"].as_u64().ok_or("Invalid size")?;
        let chunk = STANDARD.decode(response["data"].as_str().ok_or("Missing file data")?)?;
        if (offset == 0 && fs2::available_space(parent)? < size.saturating_add(16 * 1024 * 1024))
            || offset + chunk.len() as u64 > size
            || (chunk.is_empty() && offset < size)
        {
            return Err("Could not copy the entire file. Check disk space and file size.".into());
        }
        output.write_all(&chunk)?;
        hash.update(&chunk);
        offset += chunk.len() as u64;
        if offset == size {
            break;
        }
    }
    output.as_file().sync_all()?;
    output.persist_noclobber(path)?;
    Ok(json!(format!("{:x}", hash.finalize())))
}

#[test]
fn exports_never_replace_files_or_publish_incomplete_bytes() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("copy");
    let selected = || FileSelection {
        volume: 0,
        trail: Vec::new(),
        index: 1,
        stream: None,
        name: "copy".into(),
    };
    let chunk = |_: Value| Ok(json!({"size":3,"data":STANDARD.encode(b"abc")}));
    assert!(save_to(selected(), &path, |_| Ok(json!({"size":3,"data":""}))).is_err());
    assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 0);
    assert_eq!(
        save_to(selected(), &path, chunk).unwrap(),
        format!("{:x}", Sha256::digest(b"abc"))
    );
    assert!(save_to(selected(), &path, |_| panic!("must not reread")).is_err());
    assert_eq!(std::fs::read(path).unwrap(), b"abc");
}
#[tauri::command]
pub(crate) async fn save_image_file(
    app: tauri::AppHandle,
    sessions: tauri::State<'_, Sessions>,
    session: String,
    file: FileSelection,
) -> Response {
    let worker = sessions
        .0
        .lock()
        .map_err(|e| e.to_string())?
        .as_ref()
        .filter(|(key, _)| key == &session)
        .map(|(_, w)| w.clone())
        .ok_or("Image closed")?;
    tauri::async_runtime::spawn_blocking(move || {
        let name = if super::super::extract::safe_name(&file.name) {
            file.name.as_str()
        } else {
            "evidence.bin"
        };
        let Some(path) = app
            .dialog()
            .file()
            .set_title("Save a copy under a new name")
            .set_file_name(name)
            .blocking_save_file()
        else {
            return Ok(Value::Null);
        };
        let dest = path.into_path().map_err(|e| e.to_string())?;
        save(&worker, file, &dest).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

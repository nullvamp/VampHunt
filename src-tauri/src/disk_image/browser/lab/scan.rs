//! The guest gets opaque numeric handles. Names and paths always originate in
//! the selected folder or TSK directory. No host path comes back from a script.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use cap_std::fs::{Dir, Metadata};
use std::{
    collections::HashSet,
    io::{Seek, SeekFrom},
    path::PathBuf,
};

pub(super) fn link(m: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use cap_std::fs::MetadataExt;
        if m.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    m.file_type().is_symlink()
}
enum Source {
    Folder(Dir),
    Disk(Image, usize),
}
#[derive(Clone)]
enum Location {
    Host(PathBuf, Option<cap_std::time::SystemTime>),
    Disk(Vec<usize>),
}
#[derive(Clone)]
struct Node {
    failed: bool,
    parent: usize,
    name: String,
    location: Location,
    folder: bool,
    size: u64,
}
struct Entry {
    name: String,
    node: Node,
    mtime: u64,
    atime: u64,
    target: Option<String>,
}
pub(super) struct Reader {
    source: Source,
    posix_links: bool,
    nodes: Vec<Node>,
    listed: HashSet<usize>,
    directories: HashSet<u64>,
    pending: Option<(usize, usize, Vec<Entry>)>,
    budget: usize,
    access: Access,
    pub(super) table: Table,
}
// Keep a bounded UI preview. Stream the full record straight to the case so
// a large number of exclusions cannot fill the reader's response pipe.
struct Access {
    case: String,
    source: String,
    log: Option<io::BufWriter<cap_std::fs::File>>,
}
impl Access {
    fn issue(&mut self, table: &mut Table, path: &str, reason: &str, excluded: bool) {
        let (kind, preview) = if excluded {
            table.excluded += 1;
            ("excluded", &mut table.exclusions)
        } else {
            table.skipped += 1;
            ("unreadable", &mut table.warnings)
        };
        if preview.len() < 8 {
            preview.push(format!("{path} — {reason}").chars().take(600).collect());
        }
        if self.case.is_empty() || table.access_error.is_some() {
            return;
        }
        let mut write = || -> Result<()> {
            if self.log.is_none() {
                let (name, file) = history::access_log(&self.case, &self.source)?;
                table.access_log = Some(name);
                self.log = Some(file);
            }
            let out = self.log.as_mut().unwrap();
            serde_json::to_writer(
                &mut *out,
                &json!({"status":kind,"path":path,"reason":reason}),
            )?;
            out.write_all(b"\n")?;
            Ok(())
        };
        if let Err(e) = write() {
            table.access_error = Some(e.to_string());
        }
    }
}
fn reason(e: &(dyn std::error::Error + 'static)) -> String {
    if let Some(err) = e.downcast_ref::<io::Error>() {
        if err.kind() == io::ErrorKind::PermissionDenied {
            return format!("Permission denied. {err}");
        }
        #[cfg(windows)]
        if matches!(err.raw_os_error(), Some(32 | 33)) {
            return format!("Locked by another program. {err}");
        }
    }
    e.to_string()
}
fn time(t: std::io::Result<cap_std::time::SystemTime>) -> u64 {
    t.ok()
        .and_then(|t| t.into_std().duration_since(std::time::UNIX_EPOCH).ok())
        .and_then(|t| t.as_nanos().try_into().ok())
        .unwrap_or(0)
}
fn stamp(s: i64, n: u32) -> u64 {
    if s < 0 {
        return 0;
    }
    (s as u64)
        .checked_mul(1_000_000_000)
        .and_then(|t| t.checked_add(n as u64))
        .unwrap_or(0)
}
impl Reader {
    pub(super) fn new(job: &Job) -> Result<Self> {
        let path = Path::new(&job.source);
        if !path.is_absolute() {
            return Err("Choose a collected folder or disk image.".into());
        }
        let (source, location) = if let Some(volume) = job.volume {
            let image = Image::open(path)?;
            if job.selection.as_deref() != Some(&image.inputs.selection_stamp()) {
                return Err(
                    "The image or one of its parts has changed. Select the image again.".into(),
                );
            }
            let selected = image
                .disk
                .volumes
                .get(volume)
                .ok_or("Choose a readable volume.")?;
            if let Some(issue) = &selected.issue {
                return Err(format!("{} — {issue}", selected.folder).into());
            }
            if job.volume_folder.as_deref() != Some(&selected.folder) {
                return Err("The selected volume has changed. Select the image again.".into());
            }
            (Source::Disk(image, volume), Location::Disk(vec![]))
        } else {
            (
                Source::Folder(
                    Dir::open_ambient_dir(path, cap_std::ambient_authority())
                        .map_err(|e| format!("{} — {}", path.display(), reason(&e)))?,
                ),
                Location::Host(PathBuf::new(), None),
            )
        };
        Ok(Self {
            source,
            posix_links: job.mount.is_some()
                && matches!(job.language, Language::Bash | Language::Zsh),
            nodes: vec![Node {
                failed: false,
                name: "evidence".into(),
                parent: 0,
                location,
                folder: true,
                size: 0,
            }],
            listed: HashSet::new(),
            directories: HashSet::new(),
            pending: None,
            budget: 0,
            access: Access {
                case: job.case.clone(),
                source: job.source.clone(),
                log: None,
            },
            table: Table::default(),
        })
    }
    fn node(&self, n: usize) -> Result<&Node> {
        self.nodes
            .get(n.wrapping_sub(1))
            .ok_or("Invalid evidence handle.".into())
    }
    fn path(&self, mut id: usize) -> String {
        let mut parts = Vec::new();
        while let Ok(node) = self.node(id) {
            parts.push(node.name.as_str());
            id = node.parent;
        }
        parts.reverse();
        format!("/{}", parts.join("/"))
    }
    pub(super) fn failure(&mut self, req: &Value, err: &(dyn std::error::Error + 'static)) {
        let path = match req[0].as_str() {
            Some("case") => format!("Case / {}", req[1].as_str().unwrap_or("view")),
            _ => {
                // FUSE retries failed reads, sometimes at different offsets.
                // Count the entry once and retain the first host-side reason.
                let id = req[1].as_u64().unwrap_or(1) as usize;
                if let Some(node) = self.nodes.get_mut(id.wrapping_sub(1)) {
                    if std::mem::replace(&mut node.failed, true) {
                        return;
                    }
                }
                self.path(id)
            }
        };
        self.access
            .issue(&mut self.table, &path, &reason(err), false);
    }
    pub(super) fn complete(
        &mut self,
        components: Vec<String>,
        prefix: String,
        windows: bool,
    ) -> Result<Value> {
        let mut current = 1;
        for part in components {
            let mut exact = None;
            let mut folded = None;
            let mut ambiguous = false;
            for entry in self.children(current)? {
                if entry.name == part {
                    exact = Some(entry.node);
                    break;
                }
                if windows && entry.name.to_lowercase() == part.to_lowercase() {
                    ambiguous |= folded.replace(entry.node).is_some();
                }
            }
            let node = exact
                .or_else(|| if ambiguous { None } else { folded })
                .filter(|n| n.folder)
                .ok_or("Unknown or ambiguous directory.")?;
            self.nodes.push(node);
            current = self.nodes.len();
        }
        let fold = |n: &str| {
            if windows {
                n.to_lowercase()
            } else {
                n.to_owned()
            }
        };
        let start = fold(&prefix);
        let mut rows: Vec<_> = self
            .children(current)?
            .into_iter()
            .filter(|e| fold(&e.name).starts_with(&start))
            .map(|e| (!e.node.folder, e.name))
            .collect();
        rows.sort_unstable();
        let result = rows
            .into_iter()
            .take(150)
            .map(|(file, name)| json!({"name":name,"folder":!file}))
            .collect();
        if let Source::Disk(image, _) = &mut self.source {
            image.inputs.check_unchanged()?;
        }
        Ok(Value::Array(result))
    }
    pub(super) fn exclude_link(&mut self, id: usize) -> Result<Value> {
        self.node(id)?;
        let path = self.path(id);
        self.access.issue(
            &mut self.table,
            &path,
            "Link outside selected root or too long",
            true,
        );
        Ok(Value::Null)
    }
    fn children(&mut self, id: usize) -> Result<Vec<Entry>> {
        let node = self.node(id)?.clone();
        if !node.folder || !self.listed.insert(id) {
            return Err("Invalid directory request.".into());
        }
        let mut items = vec![];
        let parent = self.path(id);
        let mut names = HashSet::new();
        let mut add = |item: Entry, access: &mut Access, table: &mut Table| -> Result<()> {
            if item.name.is_empty()
                || item.name.len() > 255
                || item.name.contains(['/', '\0', '\u{fffd}'])
                || item.name == "."
                || item.name == ".."
                || !names.insert(item.name.clone())
            {
                access.issue(
                    table,
                    &format!("{parent}/{}", item.name),
                    "Ambiguous or unsupported name. Check Image explorer.",
                    false,
                );
                return Ok(());
            }
            self.budget += item.target.as_ref().map_or(0, String::len)
                + item.name.len() * 2
                + 192
                + match &item.node.location {
                    Location::Host(path, _) => path.as_os_str().len(),
                    Location::Disk(trail) => trail.len() * 8,
                };
            if self.budget > 512_000_000 {
                return Err("Directory metadata limit reached. Choose a smaller source.".into());
            }
            items.push(item);
            Ok(())
        };
        match (&mut self.source, node.location) {
            (Source::Disk(image, vol), Location::Disk(trail)) => {
                let dir = image.directory(*vol, &trail)?;
                for n in &dir.listing.names {
                    if n.deleted {
                        self.access.issue(
                            &mut self.table,
                            &format!("{parent}/{}", n.name),
                            "Deleted entry",
                            true,
                        );
                        continue;
                    }
                    let info = match dir.info(n.index) {
                        Ok(m) => m,
                        Err(e) => {
                            self.access.issue(
                                &mut self.table,
                                &format!("{parent}/{}", n.name),
                                &reason(e.as_ref()),
                                false,
                            );
                            continue;
                        }
                    };
                    let target = if self.posix_links && info.kind == 3 {
                        let mut buf = [0; 4096];
                        let count = unsafe {
                            tsk_reader::vh_browser_link(
                                dir.handle,
                                n.index,
                                buf.as_mut_ptr(),
                                buf.len(),
                            )
                        };
                        std::str::from_utf8(&buf[..count])
                            .ok()
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                    } else {
                        None
                    };
                    if matches!(info.kind, 3 | 4) && target.is_none() {
                        self.access.issue(
                            &mut self.table,
                            &format!("{parent}/{}", n.name),
                            if info.kind == 3 {
                                "Link"
                            } else {
                                "Special record"
                            },
                            true,
                        );
                        continue;
                    }
                    if !matches!(info.kind, 1 | 2) && target.is_none() {
                        self.access.issue(
                            &mut self.table,
                            &format!("{parent}/{}", n.name),
                            "No usable file metadata",
                            false,
                        );
                        continue;
                    }
                    let folder = info.kind == 2;
                    if folder && !self.directories.insert(info.record) {
                        self.access.issue(
                            &mut self.table,
                            &format!("{parent}/{}", n.name),
                            "Repeated directory",
                            true,
                        );
                        continue;
                    }
                    let mut path = trail.clone();
                    path.push(n.index);
                    let local = dir.local;
                    if local && self.table.time_notice.is_none() {
                        self.table.time_notice=Some("FAT stores local times without an offset. The VM uses 1970-01-01 as a placeholder for unknown UTC times. Check Image explorer for the original local values.".into())
                    }
                    let convert = |s, n| if local { 0 } else { stamp(s, n) };
                    add(
                        Entry {
                            name: n.name.clone(),
                            target,
                            node: Node {
                                failed: false,
                                parent: id,
                                name: n.name.clone(),
                                location: Location::Disk(path),
                                folder,
                                size: info.size.max(0) as u64,
                            },
                            mtime: convert(info.modified, info.modified_ns),
                            atime: convert(info.accessed, info.accessed_ns),
                        },
                        &mut self.access,
                        &mut self.table,
                    )?;
                }
            }
            (Source::Folder(root), Location::Host(rel, _)) => {
                let entries = if rel.as_os_str().is_empty() {
                    root.entries()?
                } else {
                    root.read_dir(&rel)?
                };
                for e in entries {
                    let os = match e {
                        Ok(e) => e.file_name(),
                        Err(e) => {
                            self.access
                                .issue(&mut self.table, &parent, &reason(&e), false);
                            continue;
                        }
                    };
                    let Some(name) = os.to_str() else {
                        self.access.issue(
                            &mut self.table,
                            &format!("{parent}/{os:?}"),
                            "Unreadable file name",
                            false,
                        );
                        continue;
                    };
                    let child = rel.join(name);
                    let m = match root.symlink_metadata(&child) {
                        Ok(m) => m,
                        Err(e) => {
                            self.access.issue(
                                &mut self.table,
                                &format!("{parent}/{name}"),
                                &reason(&e),
                                false,
                            );
                            continue;
                        }
                    };
                    if link(&m) || !(m.is_file() || m.is_dir()) {
                        self.access.issue(
                            &mut self.table,
                            &format!("{parent}/{name}"),
                            if link(&m) {
                                "Link or reparse point"
                            } else {
                                "Special file"
                            },
                            true,
                        );
                        continue;
                    }
                    add(
                        Entry {
                            name: name.into(),
                            target: None,
                            node: Node {
                                failed: false,
                                parent: id,
                                name: name.into(),
                                location: Location::Host(child, m.modified().ok()),
                                folder: m.is_dir(),
                                size: if m.is_dir() { 0 } else { m.len() },
                            },
                            mtime: time(m.modified()),
                            atime: time(m.accessed()),
                        },
                        &mut self.access,
                        &mut self.table,
                    )?;
                }
            }
            _ => return Err("Invalid source.".into()),
        }
        items.reverse();
        Ok(items)
    }
    pub(super) fn list(&mut self, id: usize, cursor: usize) -> Result<Value> {
        let mut items = if cursor == 0 {
            self.children(id)?
        } else {
            let (previous, pos, items) = self.pending.take().ok_or("Invalid listing cursor.")?;
            if id != previous || pos != cursor {
                return Err("Unexpected directory cursor.".into());
            }
            items
        };
        let mut batch = vec![];
        while batch.len() < 512 {
            let Some(item) = items.pop() else { break };
            let number = self.nodes.len() + 1;
            batch.push(json!([
                number,
                item.name,
                item.node.folder,
                item.node.size,
                item.mtime,
                item.atime,
                item.target
            ]));
            self.nodes.push(item.node);
            self.table.checked += 1;
        }
        let next = if items.is_empty() {
            None
        } else {
            let pos = cursor + batch.len();
            self.pending = Some((id, pos, items));
            Some(pos)
        };
        Ok(json!([batch, next]))
    }
    pub(super) fn read(&mut self, id: usize, pos: u64, len: usize) -> Result<Value> {
        let node = self.node(id)?.clone();
        if node.folder || len > 131072 {
            return Err("Invalid byte range.".into());
        }
        if pos >= node.size {
            return Ok(json!(""));
        }
        let mut buf = vec![0; (node.size - pos).min(len as u64) as usize];
        match (&mut self.source, node.location) {
            (Source::Disk(image, vol), Location::Disk(path)) => {
                let (index, parent) = path.split_last().ok_or("Bad file handle")?;
                image
                    .directory(*vol, parent)?
                    .read(*index, None, pos, &mut buf)?;
            }
            (Source::Folder(root), Location::Host(path, time)) => {
                let m = root.symlink_metadata(&path)?;
                if link(&m) || !m.is_file() {
                    return Err("Selected file was redirected.".into());
                }
                let mut file = root.open(&path)?;
                file.seek(SeekFrom::Start(pos))?;
                file.read_exact(&mut buf)?;
                let last = file.metadata()?;
                if last.len() != node.size || last.modified().ok() != time {
                    return Err("A file changed during the search.".into());
                }
            }
            _ => return Err("Invalid file source.".into()),
        }
        Ok(Value::String(STANDARD.encode(buf)))
    }
    pub(super) fn snapshot(&mut self) -> Result<Table> {
        if let Some(mut log) = self.access.log.take() {
            if let Err(e) = log.flush().and_then(|_| log.get_ref().sync_all()) {
                self.table.access_error = Some(format!("Could not save the access log. {e}"));
            }
        }
        if let Source::Disk(image, _) = &mut self.source {
            image.inputs.check_unchanged()?;
        }
        let result = std::mem::take(&mut self.table);
        self.table.time_notice = result.time_notice.clone();
        Ok(result)
    }
    #[cfg(test)]
    pub(super) fn finish(mut self) -> Result<Table> {
        self.snapshot()
    }
}

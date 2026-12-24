//! One read-only worker per open image. Paths inside the disk are directory
//! entry indexes, never Windows paths. Only one directory and one page of
//! file metadata need to be loaded at any time.
use super::{
    extension,
    layout::{Disk, View},
    recovery::read_at,
    source::Inputs,
    supported, Result,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use positioned_io::ReadAt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    ffi::{c_char, c_void, CStr},
    io::{self, BufRead, BufReader, Read, Write},
    path::Path,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::{Arc, Mutex},
};

const FLAG: &str = "--browse-disk-image";
const PAGE: usize = 80;
const WINDOW: usize = 4096;

#[derive(Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub(crate) enum Request {
    Open {
        source: String,
    },
    List {
        volume: usize,
        trail: Vec<usize>,
        query: String,
        deleted_only: bool,
        page: usize,
    },
    Read {
        volume: usize,
        trail: Vec<usize>,
        index: Option<usize>,
        stream: Option<u16>,
        offset: u64,
    },
    Copy {
        volume: usize,
        trail: Vec<usize>,
        index: usize,
        stream: Option<u16>,
        offset: u64,
    },
    Picture {
        volume: usize,
        trail: Vec<usize>,
        index: usize,
        stream: Option<u16>,
    },
    Search {
        query: String,
        reset: bool,
    },
    Locate {
        volume: usize,
        trail: Vec<usize>,
        folders: Vec<String>,
        index: usize,
        name: String,
        deleted: bool,
    },
    Hash {
        volume: usize,
        trail: Vec<usize>,
        index: usize,
        stream: Option<u16>,
    },
}

struct Name {
    index: usize,
    name: String,
    key: String,
    directory: bool,
    deleted: bool,
}
#[derive(Default)]
struct Entries {
    names: Vec<Name>,
    bytes: usize,
}
// TSK owns the name only for this call. Do not obtain metadata during
// enumeration: some $MFT directories contain hundreds of thousands of rows.
unsafe extern "C" fn entry(
    ctx: *mut c_void,
    index: usize,
    name: *const c_char,
    folder: i32,
    deleted: i32,
) -> i32 {
    let list = &mut *ctx.cast::<Entries>();
    let name = CStr::from_ptr(name).to_string_lossy().into_owned();
    list.bytes += name.len();
    if list.names.len() >= 1_000_000 || list.bytes > 128 * 1024 * 1024 || name.len() > 4096 {
        return 1;
    }
    list.names.push(Name {
        index,
        key: name.to_lowercase(),
        name,
        directory: folder != 0,
        deleted: deleted != 0,
    });
    0
}

#[derive(Serialize)]
struct StreamInfo {
    id: u16,
    name: String,
    size: u64,
}
unsafe extern "C" fn add_stream(ctx: *mut c_void, id: u16, name: *const c_char, size: i64) -> i32 {
    let streams = &mut *ctx.cast::<Vec<StreamInfo>>();
    if streams.len() >= 512 {
        return 1;
    }
    streams.push(StreamInfo {
        id,
        name: CStr::from_ptr(name).to_string_lossy().into_owned(),
        size: size as u64,
    });
    0
}
pub(super) struct Directory {
    pub(super) handle: *mut c_void,
    // A stable address for the borrowed pointer in the C reader.
    _view: Box<View>,
    volume: usize,
    local: bool,
    ntfs: bool,
    trail: Option<Vec<usize>>,
    listing: Entries,
}
impl Drop for Directory {
    fn drop(&mut self) {
        // The TSK directory, filesystem and image close before _view drops.
        unsafe { tsk_reader::vh_browser_close(self.handle) }
    }
}
impl Directory {
    fn open(disk: &Disk, volume: usize) -> Result<Self> {
        let v = disk.volumes.get(volume).ok_or("Volume unavailable")?;
        Self::from_view(v, disk.view(volume), volume)
    }
    pub(super) fn from_view(v: &super::Volume, view: View, volume: usize) -> Result<Self> {
        let kind = v.reader_kind()?;
        let view = Box::new(view);
        let handle = unsafe {
            tsk_reader::vh_browser_open(
                std::ptr::from_ref(view.as_ref()).cast_mut().cast(),
                view.size.try_into()?,
                kind,
                v.apfs_block.unwrap_or_default(),
                read_at,
            )
        };
        if handle.is_null() {
            return Err(
                "Cannot read this filesystem. You can still inspect the volume in hex.".into(),
            );
        }
        Ok(Self {
            handle,
            _view: view,
            volume,
            local: kind == 2,
            ntfs: kind == 1,
            trail: None,
            listing: Entries::default(),
        })
    }

    pub(super) fn load(&mut self, trail: &[usize]) -> Result<()> {
        if self.trail.as_deref() == Some(trail) {
            return Ok(());
        }
        let mut next = Entries::default();
        let status = unsafe {
            tsk_reader::vh_browser_list(
                self.handle,
                trail.as_ptr(),
                trail.len(),
                std::ptr::from_mut(&mut next).cast(),
                entry,
            )
        };
        match status {
            -2 => return Err("This directory exceeds the safe listing size.".into()),
            0 => {}
            _ => {
                return Err(
                    "Cannot open this folder. Deleted directories and links are not followed."
                        .into(),
                )
            }
        }
        next.names.sort_unstable_by(|a, b| {
            b.directory
                .cmp(&a.directory)
                .then_with(|| a.key.cmp(&b.key))
                .then(a.index.cmp(&b.index))
        });
        self.listing = next;
        self.trail = Some(trail.to_owned());
        Ok(())
    }

    pub(super) fn live_names(&self) -> Vec<(usize, String)> {
        self.listing
            .names
            .iter()
            .filter(|x| !x.deleted)
            .map(|x| (x.index, x.name.clone()))
            .collect()
    }
    fn streams(&self, index: usize) -> Result<Vec<StreamInfo>> {
        let mut items = Vec::new();
        if self.ntfs
            && unsafe {
                tsk_reader::vh_streams(
                    self.handle,
                    index,
                    std::ptr::from_mut(&mut items).cast(),
                    add_stream,
                )
            } != 0
        {
            return Err("Too many NTFS streams on this entry.".into());
        }
        Ok(items)
    }
    pub(super) fn info(&self, index: usize) -> Result<tsk_reader::BrowserInfo> {
        let mut info = tsk_reader::BrowserInfo::default();
        if unsafe { tsk_reader::vh_browser_info(self.handle, index, &mut info) } != 0 {
            return Err("Directory entry unavailable".into());
        }
        Ok(info)
    }
    fn timestamp(&self, seconds: i64, nanos: u32) -> Option<String> {
        if seconds == 0 && nanos == 0 {
            return None;
        }
        let date = chrono::DateTime::from_timestamp(seconds, nanos)?;
        // The standalone worker uses a neutral clock for TSK's FAT mktime.
        Some(if self.local {
            date.format("%Y-%m-%d %H:%M:%S local").to_string()
        } else {
            date.to_rfc3339()
        })
    }
    fn list(&self, query: &str, deleted_only: bool, page: usize) -> Result<Value> {
        let query = query.trim().to_lowercase();
        let start = page.saturating_mul(PAGE);
        let mut rows = Vec::new();
        let mut count = 0usize;
        for item in &self.listing.names {
            if (deleted_only && !item.deleted) || !item.key.contains(&query) {
                continue;
            }
            count += 1;
            if count <= start || rows.len() == PAGE {
                continue;
            }
            let info = self.info(item.index)?;
            let kind = match info.kind {
                1 => "file",
                2 => "folder",
                3 => "link",
                _ => "record",
            };
            rows.push(
                json!({"index":item.index,"name":item.name,"deleted":item.deleted,
                "record":info.record.to_string(),"kind":kind,"streams":self.streams(item.index)?,"size":u64::try_from(info.size).ok(),
                "modified":self.timestamp(info.modified,info.modified_ns),
                "created":self.timestamp(info.created,info.created_ns),
                "accessed":self.timestamp(info.accessed,info.accessed_ns)}),
            );
        }
        Ok(json!({"rows":rows,"count":count,"page_size":PAGE}))
    }
    fn file_len(&self, index: usize, stream: Option<u16>) -> Result<u64> {
        if let Some(id) = stream {
            return self
                .streams(index)?
                .into_iter()
                .find(|s| s.id == id)
                .map(|s| s.size)
                .ok_or_else(|| "Stream unavailable".into());
        }
        let info = self.info(index)?;
        if info.kind != 1 {
            return Err("No readable file data for this entry.".into());
        }
        Ok(info.size.try_into()?)
    }
    pub(super) fn read(
        &self,
        index: usize,
        stream: Option<u16>,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<()> {
        let error = unsafe {
            tsk_reader::vh_browser_read(
                self.handle,
                index,
                stream.map_or(-1, i32::from),
                offset.try_into()?,
                buf.as_mut_ptr(),
                buf.len(),
                std::ptr::null_mut(),
                None,
            )
        };
        if !error.is_null() {
            return Err(unsafe { CStr::from_ptr(error) }
                .to_string_lossy()
                .into_owned()
                .into());
        }
        Ok(())
    }
    fn hash(&self, index: usize, stream: Option<u16>) -> Result<Value> {
        self.file_len(index, stream)?;
        let mut digest = Sha256::new();
        // Hold the validated attribute for the entire hash. In particular, do
        // not repeat the deleted-block allocation walk once per buffer.
        let error = unsafe {
            tsk_reader::vh_browser_read(
                self.handle,
                index,
                stream.map_or(-1, i32::from),
                0,
                std::ptr::null_mut(),
                0,
                std::ptr::from_mut(&mut digest).cast(),
                Some(hash_stream),
            )
        };
        if !error.is_null() {
            return Err(unsafe { CStr::from_ptr(error) }
                .to_string_lossy()
                .into_owned()
                .into());
        }
        Ok(json!(format!("{:x}", digest.finalize())))
    }
}

// The native reader keeps the attribute alive until this callback returns.
unsafe extern "C" fn hash_stream(ctx: *mut c_void, attr: *const c_void, size: i64) -> i32 {
    let digest = &mut *ctx.cast::<Sha256>();
    let mut buf = vec![0u8; 1024 * 1024];
    let mut pos = 0;
    while pos < size {
        let n = (size - pos).min(buf.len() as i64) as usize;
        if tsk_reader::vh_attr_read(attr, pos, buf.as_mut_ptr(), n) != n as i64 {
            return 1;
        }
        digest.update(&buf[..n]);
        pos += n as i64;
    }
    0
}

struct Image {
    dir: Option<Directory>,
    disk: Disk,
    inputs: Inputs,
    search: Option<Search>,
}
impl Image {
    fn open(path: &Path) -> Result<Self> {
        if !supported(&extension(path)) {
            return Err("Choose a VMDK, VHD, VHDX, E01, Ex01 or raw image.".into());
        }
        let path = path.canonicalize().map_err(|_| {
            "The original disk image is unavailable. Choose its current location. Saved case data stays in place."
        })?;
        let mut inputs = Inputs::new(&path)?;
        let disk = Disk::inspect(inputs.preview(&path)?, true)?;
        Ok(Self {
            dir: None,
            disk,
            inputs,
            search: None,
        })
    }
    fn describe(&self) -> Value {
        json!({"format":self.disk.format,"layout":self.disk.layout,"size":self.disk.size,"volumes":self.disk.volumes,"selection":self.inputs.selection_stamp()})
    }
    fn directory(&mut self, volume: usize, trail: &[usize]) -> Result<&Directory> {
        if self.dir.as_ref().map(|d| d.volume) != Some(volume) {
            self.dir = Some(Directory::open(&self.disk, volume)?);
        }
        let dir = self.dir.as_mut().unwrap();
        dir.load(trail)?;
        Ok(dir)
    }
    fn request(&mut self, req: Request) -> Result<Value> {
        self.inputs.check_unchanged()?;
        match req {
            Request::Open { .. } => Err("An image is already open.".into()),
            Request::List {
                volume,
                trail,
                query,
                deleted_only,
                page,
            } => self
                .directory(volume, &trail)?
                .list(&query, deleted_only, page),
            Request::Locate {
                volume,
                trail,
                folders,
                index,
                name,
                deleted,
            } => {
                if folders.len() != trail.len() || trail.len() > 128 {
                    return Err("Invalid bookmark".into());
                }
                let mut parents = Vec::new();
                for (i, idx) in trail.iter().enumerate() {
                    let dir = self.directory(volume, &trail[..i])?;
                    let node = dir
                        .listing
                        .names
                        .iter()
                        .find(|n| n.index == *idx && n.name == folders[i] && !n.deleted)
                        .ok_or("Folder changed since this entry was saved")?;
                    parents.push(json!({"name":node.name,"index":node.index,"kind":"folder"}));
                }
                let dir = self.directory(volume, &trail)?;
                let pos = dir
                    .listing
                    .names
                    .iter()
                    .position(|n| n.index == index && n.name == name && n.deleted == deleted)
                    .ok_or("Entry changed since it was saved")?;
                let page = pos / PAGE;
                let mut listing = dir.list("", false, page)?;
                let item = listing["rows"][pos % PAGE].take();
                Ok(json!({"parents":parents,"entry":item,"page":page}))
            }
            Request::Search { query, reset } => {
                if reset {
                    self.search = Some(Search::new(&self.disk, &query)?);
                }
                self.search
                    .as_mut()
                    .ok_or("Start a new search.")?
                    .step(&self.disk)
            }
            Request::Copy {
                volume,
                trail,
                index,
                stream,
                offset,
            } => {
                let dir = self.directory(volume, &trail)?;
                let size = dir.file_len(index, stream)?;
                let len = size
                    .checked_sub(offset)
                    .ok_or("Offset outside file")?
                    .min(1024 * 1024);
                let mut bytes = vec![0; len as usize];
                dir.read(index, stream, offset, &mut bytes)?;
                Ok(json!({"size":size,"data":STANDARD.encode(bytes)}))
            }
            Request::Picture {
                volume,
                trail,
                index,
                stream,
            } => {
                let dir = self.directory(volume, &trail)?;
                let size = dir.file_len(index, stream)?;
                if size == 0 || size > 2 * 1024 * 1024 {
                    return Err("Use Text or Hex for images larger than 2 MiB.".into());
                }
                let mut bytes = vec![0; size as usize];
                dir.read(index, stream, 0, &mut bytes)?;
                let mime = super::carve::picture(&bytes)
                    .ok_or("Unsupported or damaged image. Use Text or Hex.")?;
                Ok(json!(format!(
                    "data:{mime};base64,{}",
                    STANDARD.encode(bytes)
                )))
            }
            Request::Hash {
                volume,
                trail,
                index,
                stream,
            } => self.directory(volume, &trail)?.hash(index, stream),
            Request::Read {
                volume,
                trail,
                index,
                offset,
                stream,
            } => {
                if stream.is_some() && index.is_none() {
                    return Err("A named stream requires a file.".into());
                }
                let size = if let Some(i) = index {
                    self.directory(volume, &trail)?.file_len(i, stream)?
                } else {
                    self.disk
                        .volumes
                        .get(volume)
                        .ok_or("Volume unavailable")?
                        .size
                };
                let n = size
                    .checked_sub(offset)
                    .ok_or("Offset is outside the selection.")?
                    .min(WINDOW as u64);
                let mut buf = vec![0u8; n as usize];
                if let Some(i) = index {
                    self.directory(volume, &trail)?
                        .read(i, stream, offset, &mut buf)?;
                } else {
                    self.disk.view(volume).read_exact_at(offset, &mut buf)?;
                }
                Ok(json!({"data":STANDARD.encode(buf),"offset":offset,"size":size,"window":WINDOW}))
            }
        }
    }
}

pub(crate) mod tools;
pub(crate) mod lab;
use tools::Search;

// A blocked filesystem call must never hold the mutex used by Close. Keep
// pipe I/O on a blocking thread and the child handle independently killable.
type Response = std::result::Result<Value, String>;
struct Worker {
    child: Mutex<Child>,
    pipes: Mutex<(ChildStdin, BufReader<ChildStdout>)>,
}
impl Worker {
    fn start() -> io::Result<Self> {
        Self::with_flag(FLAG)
    }
    fn with_flag(flag: &str) -> io::Result<Self> {
        let mut command = Command::new(std::env::current_exe()?);
        command
            .arg(flag)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .env("TZ", "UTC0");
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x08000000 | 0x00004000);
        }
        let mut child = command.spawn()?;
        let pipes = (
            child.stdin.take().unwrap(),
            BufReader::new(child.stdout.take().unwrap()),
        );
        Ok(Self {
            child: Mutex::new(child),
            pipes: Mutex::new(pipes),
        })
    }
    fn exchange(&self, line: &[u8]) -> io::Result<Response> {
        let mut pipes = self
            .pipes
            .lock()
            .map_err(|_| io::Error::other("Image reader busy"))?;
        let (input, output) = &mut *pipes;
        input.write_all(line)?;
        input.write_all(b"\n")?;
        input.flush()?;
        let mut response = Vec::new();
        output
            .take(4 * 1024 * 1024)
            .read_until(b'\n', &mut response)?;
        if response.last() != Some(&b'\n') {
            return Err(io::Error::other("Reader disconnected"));
        }
        Ok(serde_json::from_slice(&response)?)
    }
    fn stop(&self) {
        if let Ok(mut p) = self.child.lock() {
            let _ = p.kill();
            let _ = p.wait();
        }
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        self.stop()
    }
}

#[derive(Default, Clone)]
pub(crate) struct Sessions(Arc<Mutex<Option<(String, Arc<Worker>)>>>);
impl Sessions {
    fn close(&self, id: &str) {
        let worker = self.0.lock().ok().and_then(|mut active| {
            if active.as_ref().is_some_and(|(key, _)| key == id) {
                active.take()
            } else {
                None
            }
        });
        if let Some((_, w)) = worker {
            w.stop()
        }
    }
}

#[tauri::command]
pub(crate) async fn close_image_browser(
    session: String,
    sessions: tauri::State<'_, Sessions>,
) -> std::result::Result<(), String> {
    let registry = sessions.inner().clone();
    tauri::async_runtime::spawn_blocking(move || registry.close(&session))
        .await
        .map_err(|e| e.to_string())
}
#[tauri::command]
pub(crate) async fn browse_image(
    session: String,
    request: Request,
    sessions: tauri::State<'_, Sessions>,
) -> Response {
    let registry = sessions.inner().clone();
    let data = serde_json::to_vec(&request).map_err(|e| e.to_string())?;
    if session.is_empty() || session.len() > 80 || data.len() > 65535 {
        return Err("Invalid image request".into());
    }
    let opening = matches!(request, Request::Open { .. });
    let worker = if opening {
        let w = Arc::new(Worker::start().map_err(|e| e.to_string())?);
        let previous = registry
            .0
            .lock()
            .map_err(|e| e.to_string())?
            .replace((session.clone(), w.clone()));
        if let Some((_, old)) = previous {
            old.stop()
        }
        w
    } else {
        registry
            .0
            .lock()
            .map_err(|e| e.to_string())?
            .as_ref()
            .filter(|(key, _)| key == &session)
            .map(|(_, w)| w.clone())
            .ok_or("Image closed. Reopen the image to continue.")?
    };
    tauri::async_runtime::spawn_blocking(move || {
        let result = worker.exchange(&data);
        if result.is_err() || (opening && matches!(result, Ok(Err(_)))) {
            registry.close(&session)
        }
        result.unwrap_or_else(|_| {
            Err("The image reader stopped. Reopen the image to continue.".into())
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

pub(crate) fn worker_requested() -> bool {
    if std::env::args_os().nth(1).as_deref() != Some(std::ffi::OsStr::new(FLAG)) {
        return false;
    }
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut input = io::stdin().lock();
        loop {
            let mut line = Vec::new();
            if input
                .by_ref()
                .take(65536)
                .read_until(b'\n', &mut line)
                .is_err()
                || line.last() != Some(&b'\n')
                || tx.send(line).is_err()
            {
                std::process::exit(0);
            }
        }
    });
    let mut image = None;
    for line in rx {
        let reply: Response = (|| -> Result<Value> {
            let req = serde_json::from_slice::<Request>(&line)?;
            if let Request::Open { source } = req {
                let opened = Image::open(Path::new(source.trim()))?;
                let value = opened.describe();
                image = Some(opened);
                Ok(value)
            } else {
                image
                    .as_mut()
                    .ok_or("Open a disk image first.")?
                    .request(req)
            }
        })()
        .map_err(|e| e.to_string());
        let mut out = io::stdout().lock();
        if serde_json::to_writer(&mut out, &reply).is_err()
            || out.write_all(b"\n").is_err()
            || out.flush().is_err()
        {
            break;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, io::Cursor, path::PathBuf};

    fn rows(image: &mut Image, trail: &[usize]) -> Vec<Value> {
        image
            .directory(0, trail)
            .unwrap()
            .list("", false, 0)
            .unwrap()["rows"]
            .as_array()
            .unwrap()
            .clone()
    }
    fn find(entries: &[Value], name: &str) -> usize {
        entries
            .iter()
            .find(|v| v["name"] == name)
            .unwrap_or_else(|| panic!("Missing {name} from {entries:?}"))["index"]
            .as_u64()
            .unwrap() as usize
    }
    fn bytes(
        image: &mut Image,
        trail: &[usize],
        index: Option<usize>,
        offset: u64,
    ) -> Result<Vec<u8>> {
        let v = image.request(Request::Read {
            volume: 0,
            trail: trail.to_vec(),
            index,
            stream: None,
            offset,
        })?;
        Ok(STANDARD.decode(v["data"].as_str().unwrap())?)
    }
    #[test]
    fn cross_folder_search_validates_bookmarks_and_export_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("search.dd");
        fs::write(&source, super::super::tests::fat()).unwrap();
        let mut image = Image::open(&source).unwrap();
        let mut page = image
            .request(Request::Search {
                query: "RELEASE".into(),
                reset: true,
            })
            .unwrap();
        while page["hits"].as_array().unwrap().is_empty() && page["done"] == false {
            page = image
                .request(Request::Search {
                    query: "RELEASE".into(),
                    reset: false,
                })
                .unwrap();
        }
        let mut hit = page["hits"][0].clone();
        assert_eq!(hit["folders"][0], "etc");
        hit["action"] = json!("locate");
        let found = image
            .request(serde_json::from_value(hit.clone()).unwrap())
            .unwrap();
        assert_eq!(found["entry"]["name"], "os-release");
        hit["action"] = json!("copy");
        hit["offset"] = json!(0);
        let export = image
            .request(serde_json::from_value(hit.clone()).unwrap())
            .unwrap();
        assert_eq!(
            STANDARD.decode(export["data"].as_str().unwrap()).unwrap(),
            b"ID=debian\n"
        );
        hit["action"] = json!("locate");
        hit["folders"][0] = json!("different");
        assert!(image.request(serde_json::from_value(hit).unwrap()).is_err());
    }
    #[test]
    fn untrusted_partition_layout_is_hex_only() {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("untrusted.dd");
        let mut raw = vec![0u8; 8192];
        raw[512..520].copy_from_slice(b"EFI PART");
        fs::write(&source, &raw).unwrap();
        let mut image = Image::open(&source).unwrap();
        assert!(image.disk.volumes[0]
            .issue
            .as_ref()
            .unwrap()
            .contains("GPT"));
        assert!(image.directory(0, &[]).is_err());
        assert_eq!(
            &bytes(&mut image, &[], None, 512).unwrap()[..8],
            b"EFI PART"
        );
        assert!(bytes(&mut image, &[], None, 8193).is_err());
        let mut inputs = Inputs::new(&source).unwrap();
        assert!(Disk::open(inputs.preview(&source).unwrap()).is_err());
    }

    #[test]
    fn switching_partitions_keeps_offsets_and_entries_separate() {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("multiple.dd");
        let mut raw = vec![0u8; 2048 * 512];
        raw[510..512].copy_from_slice(&[85, 170]);
        for (i, kind, start, count) in [(0, 7, 1u32, 2047u32), (1, 6, 2048, 4096)] {
            let offset = 446 + 16 * i;
            raw[offset + 4] = kind;
            raw[offset + 8..offset + 12].copy_from_slice(&start.to_le_bytes());
            raw[offset + 12..offset + 16].copy_from_slice(&count.to_le_bytes());
        }
        raw[515..523].copy_from_slice(b"-FVE-FS-");
        raw.extend(super::super::tests::fat());
        fs::write(&source, &raw).unwrap();
        let mut image = Image::open(&source).unwrap();
        assert_eq!(image.disk.volumes.len(), 2);
        assert_eq!(image.disk.volumes[0].filesystem, "BitLocker");
        assert!(image.directory(0, &[]).is_err());
        let files = image
            .directory(1, &[])
            .unwrap()
            .list("etc", false, 0)
            .unwrap();
        assert_eq!(files["count"], 1);
        let dir = files["rows"][0]["index"].as_u64().unwrap() as usize;
        let files = image
            .directory(1, &[dir])
            .unwrap()
            .list("", false, 0)
            .unwrap();
        assert_eq!(files["rows"][0]["name"], "os-release");
        assert_eq!(bytes(&mut image, &[], None, 2047 * 512 - 1).unwrap(), [0]);
        assert!(!image.disk.volumes[1].filesystem.is_empty());
        assert!(bytes(&mut image, &[], None, 2047 * 512 + 1).is_err());
        assert!(image.directory(0, &[dir]).is_err());
        assert_eq!(
            image
                .directory(1, &[dir])
                .unwrap()
                .list("", false, 0)
                .unwrap(),
            files
        );
    }

    #[test]
    fn folders_are_bounded_and_paths_cannot_escape() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("original.img");
        let mut raw = super::super::tests::fat();
        {
            let fs =
                fatfs::FileSystem::new(Cursor::new(&mut raw), fatfs::FsOptions::new()).unwrap();
            let root = fs.root_dir();
            for n in 0..120 {
                // An empty FAT slot with neither timestamps nor clusters is
                // indistinguishable from unused metadata to the directory reader.
                root.create_file(&format!("F{n:03}.txt"))
                    .unwrap()
                    .write_all(&[n])
                    .unwrap();
            }
            root.create_file("BLOB.bin")
                .unwrap()
                .write_all(&[0x53; 8193])
                .unwrap();
        }
        fs::write(&path, &raw).unwrap();
        let mut image = Image::open(&path).unwrap();
        let top = rows(&mut image, &[]);
        assert_eq!(top.len(), PAGE);
        let folder = find(&top, "etc");
        let blob = find(&top, "BLOB.bin");
        let dir = image.directory(0, &[]).unwrap();
        assert_eq!(
            dir.list("txt", false, 1).unwrap()["rows"]
                .as_array()
                .unwrap()
                .len(),
            41
        );
        assert_eq!(
            dir.hash(blob, None).unwrap(),
            format!("{:x}", Sha256::digest([0x53; 8193]))
        );
        assert_eq!(
            bytes(&mut image, &[], Some(blob), 4096).unwrap(),
            vec![0x53; 4096]
        );
        assert_eq!(bytes(&mut image, &[], Some(blob), 8192).unwrap(), [0x53]);
        assert!(bytes(&mut image, &[], Some(blob), 8194).is_err());
        assert!(bytes(&mut image, &[], Some(folder), 0).is_err());
        assert!(image.directory(0, &[blob]).is_err());
        assert!(image.directory(0, &[usize::MAX]).is_err());
        assert!(image.directory(1, &[]).is_err());
        let file = find(&rows(&mut image, &[folder]), "os-release");
        assert_eq!(
            bytes(&mut image, &[folder], Some(file), 0).unwrap(),
            b"ID=debian\n"
        );
        drop(image);
        assert_eq!(fs::read(path).unwrap(), raw);
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 1);
    }
    #[test]
    #[ignore = "disk_image_sample.py --fixtures and disk_containers.py"]
    fn containers_deleted_entries_and_nested_files() {
        let dir = PathBuf::from(std::env::var("VAMPHUNT_IMAGE_FIXTURES").unwrap());
        for file in [
            "Recovery.vmdk",
            "External.vmdk",
            "Child.avhd",
            "Child.avhdx",
            "Recovery.dd",
        ] {
            let mut image = Image::open(&dir.join(file)).unwrap();
            let root = rows(&mut image, &[]);
            let lost = find(&root, "_OST.TXT");
            let reused = find(&root, "_EUSED.TXT");
            assert_eq!(
                image.directory(0, &[]).unwrap().list("", true, 0).unwrap()["count"],
                2
            );
            assert_eq!(
                bytes(&mut image, &[], Some(lost), 0).unwrap(),
                b"VampHunt deleted marker\n"
            );
            assert!(bytes(&mut image, &[], Some(reused), 0).is_err());
            let var = find(&root, "var");
            let log = find(&rows(&mut image, &[var]), "log");
            let trail = [var, log];
            let auth = find(&rows(&mut image, &trail), "auth.log");
            assert!(
                String::from_utf8(bytes(&mut image, &trail, Some(auth), 0).unwrap())
                    .unwrap()
                    .contains("192.0.2.7")
            );
            assert_eq!(
                &bytes(&mut image, &[], None, 110 * 512).unwrap()[..26],
                b"VampHunt free space marker"
            );
            println!("Browsed {file}");
        }
    }
    #[test]
    #[ignore = "external NTFS and ext4 crate test fixtures"]
    fn ntfs_and_ext_files() {
        let dir = PathBuf::from(std::env::var("VAMPHUNT_IMAGE_FIXTURES").unwrap());
        let mut ntfs = Image::open(&dir.join("testfs1.img")).unwrap();
        let id = find(&rows(&mut ntfs, &[]), "1000-bytes-file");
        assert_eq!(
            bytes(&mut ntfs, &[], Some(id), 0).unwrap(),
            b"12345".repeat(200)
        );
        for file in ["ext4.vmdk", "all-types.img", "all-types-32.img"] {
            let mut image = Image::open(&dir.join(file)).unwrap();
            let home = find(&rows(&mut image, &[]), "home");
            let user = find(&rows(&mut image, &[home]), "faux");
            let trail = [home, user];
            let hello = find(&rows(&mut image, &trail), "hello.txt");
            assert_eq!(
                bytes(&mut image, &trail, Some(hello), 0).unwrap(),
                b"Hello, world!\n"
            );
        }
    }
}

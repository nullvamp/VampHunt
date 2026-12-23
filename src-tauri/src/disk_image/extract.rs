use super::{browser::Directory, layout::View, Result, Volume};
use chrono::{DateTime, Utc};
use ntfs::{
    structured_values::{NtfsFileAttributeFlags as Flags, NtfsFileNamespace},
    Ntfs, NtfsAttributeFlags, NtfsAttributeType, NtfsFile, NtfsFileFlags,
};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs,
    io::{self, BufWriter, Read, Write},
    path::{Path, PathBuf},
    time::Instant,
};

const MAX_DEPTH: usize = 64;
const RESERVE: u64 = 1024 * 1024 * 1024;

pub(super) fn safe_name(s: &str) -> bool {
    let stem = s
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    !s.is_empty()
        && !s.ends_with([' ', '.'])
        && s.encode_utf16().count() <= 255
        && !s
            .chars()
            .any(|c| c.is_control() || r#"\/:*?"<>|"#.contains(c) || c == '\u{fffd}')
        && !matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
        )
        && !(stem.starts_with("COM") || stem.starts_with("LPT"))
            .then(|| stem.get(3..))
            .flatten()
            .is_some_and(|s| s.chars().count() == 1 && "0123456789¹²³".contains(s))
}

struct FileData<'a> {
    dir: &'a Directory,
    index: usize,
    offset: u64,
    size: u64,
}
impl Read for FileData<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = (self.size - self.offset).min(buf.len() as u64) as usize;
        if count == 0 {
            return Ok(0);
        }
        self.dir
            .read(self.index, None, self.offset, &mut buf[..count])
            .map_err(io::Error::other)?;
        self.offset += count as u64;
        Ok(count)
    }
}
struct Compressed {
    owner: *mut std::ffi::c_void,
    attr: *const std::ffi::c_void,
    offset: i64,
}
impl Drop for Compressed {
    fn drop(&mut self) {
        unsafe {
            tsk_reader::vh_release_file(self.owner);
        }
    }
}
impl Read for Compressed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = unsafe {
            tsk_reader::vh_attr_read(self.attr, self.offset, buf.as_mut_ptr(), buf.len())
        };
        if n < 0 || n as usize > buf.len() {
            return Err(io::Error::other("Incomplete NTFS data"));
        }
        self.offset += n;
        Ok(n as usize)
    }
}

pub struct Export<'a> {
    pub stage: &'a Path,
    pub files: u64,
    pub bytes: u64,
    live_entries: u64,
    pub(super) checked: u64,
    pub artifacts_only: bool,
    pub scan: bool,
    pub deferred: u64,
    batch_bytes: u64,
    batch_files: u64,
    serial: u64,
    pub(super) log: BufWriter<fs::File>,
    pub(super) phase: &'static str,
    buf: Vec<u8>,
    available: u64,
    tick: Instant,
}
impl<'a> Export<'a> {
    pub fn new(stage: &'a Path) -> Result<Self> {
        fs::create_dir(stage.join("data"))?;
        Ok(Self {
            stage,
            files: 0,
            bytes: 0,
            live_entries: 0,
            checked: 0,
            artifacts_only: false,
            scan: false,
            deferred: 0,
            batch_bytes: 0,
            batch_files: 0,
            serial: 0,
            phase: "extract",
            log: BufWriter::new(fs::File::create_new(stage.join("files.jsonl"))?),
            buf: vec![0; 256 * 1024],
            available: 0,
            tick: Instant::now(),
        })
    }
    pub(super) fn progress(&mut self, extra: u64) -> Result<()> {
        if self.tick.elapsed().as_millis() >= 350 {
            super::progress_with_count(
                self.stage,
                self.phase,
                self.bytes + extra,
                0,
                self.files,
                self.checked,
            )?;
            self.tick = Instant::now();
        }
        Ok(())
    }
    fn visit_live(&mut self, v: &Volume) -> Result<()> {
        if self.live_entries >= super::directory_budget(v.size) {
            return Err("Unusually many directory entries for the volume size. Check the filesystem for repeated directory references.".into());
        }
        self.live_entries += 1;
        self.checked = self.live_entries;
        self.progress(0)
    }
    fn path(&mut self, v: &mut Volume, parent: &Path, name: &str) -> Result<Option<PathBuf>> {
        if name == "." || name == ".." {
            return Ok(None);
        }
        self.visit_live(v)?;
        if !safe_name(name) || parent.components().count() > MAX_DEPTH {
            self.skip(
                v,
                parent,
                &format!("Unsafe or unsupported name or depth: {name}"),
            )?;
            return Ok(None);
        }
        Ok(Some(parent.join(name)))
    }
    fn skip(&mut self, v: &mut Volume, path: &Path, reason: &str) -> Result<()> {
        v.skipped += 1;
        writeln!(
            self.log,
            "{}",
            serde_json::json!({"path":path,"skipped":reason})
        )?;
        Ok(())
    }
    fn folder(&mut self, v: &mut Volume, path: &Path) -> Result<bool> {
        if self.scan || self.artifacts_only {
            return Ok(true);
        }
        match fs::create_dir(self.stage.join("data").join(path)) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                self.skip(v, path, "Conflicting directory name")?;
                Ok(false)
            }
            Err(e) => Err(e.into()),
        }
    }
    fn file(
        &mut self,
        v: &mut Volume,
        path: &Path,
        size: u64,
        src: impl Read,
        modified: Option<DateTime<Utc>>,
        local: Option<String>,
    ) -> Result<()> {
        self.write_file(v, path, size, src, (modified, local), None)
    }
    pub fn flush_scan(&mut self) -> Result<()> {
        if !self.scan || self.batch_files == 0 {
            return Ok(());
        }
        self.log.flush()?;
        let ready = self.stage.join("ready");
        let next = self.stage.join("pending");
        fs::write(&next, self.serial.to_string())?;
        fs::rename(next, &ready)?;
        while ready.try_exists()? {
            std::thread::sleep(std::time::Duration::from_millis(40));
        }
        self.batch_bytes = 0;
        self.batch_files = 0;
        self.serial += 1;
        Ok(())
    }
    pub(super) fn write_file(
        &mut self,
        v: &mut Volume,
        path: &Path,
        size: u64,
        mut src: impl Read,
        times: (Option<DateTime<Utc>>, Option<String>),
        provenance: Option<serde_json::Value>,
    ) -> Result<()> {
        let (modified, local) = times;
        let is_stream = provenance
            .as_ref()
            .is_some_and(|p| p["method"] == "ntfs_stream");
        let limit = if self.phase == "extract" { 2 } else { 5 };
        if size
            > v.size
                .saturating_mul(if v.filesystem == "NTFS" { 2 } else { 1 })
            || v.bytes.saturating_add(size) > v.size.saturating_mul(limit)
        {
            return self.skip(v, path, "Logical size exceeds the volume extraction limit");
        }
        let filtering = (self.artifacts_only || self.scan) && self.phase == "extract";
        let mut prefix = Vec::new();
        if filtering {
            prefix.resize(size.min(512) as usize, 0);
            if src.read_exact(&mut prefix).is_err() {
                return self.skip(v, path, "Could not read header");
            }
            let keep = is_stream || crate::evidence::disk_parser_input(path, &prefix);
            if keep == self.scan {
                if !keep {
                    if size > 2147483648 {
                        return self.skip(v, path, "Exceeds the YARA-X limit for compact imports");
                    }
                    self.deferred += 1;
                }
                return Ok(());
            }
            if self.scan {
                if size > 2147483648 {
                    return self.skip(v, path, "Exceeds YARA-X size limit");
                }
                if self.batch_files >= 2048 || self.batch_bytes + size > 256 * 1024 * 1024 {
                    self.flush_scan()?;
                }
            }
        }
        let mut src = prefix.as_slice().chain(src);
        if size.saturating_add(RESERVE) > self.available || self.files % 256 == 0 {
            self.available = fs2::available_space(self.stage)?;
            if size.saturating_add(RESERVE) > self.available {
                return Err("Not enough space on the case drive. Allow room for the extracted files and 1 GiB of free space.".into());
            }
        }
        let target = self.stage.join("data").join(path);
        if filtering {
            fs::create_dir_all(target.parent().unwrap())?;
        }
        let output = match fs::File::create_new(&target) {
            Ok(x) => x,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                return self.skip(v, path, "Conflicting file name")
            }
            Err(e) => return Err(format!("Could not create {}: {e}", path.display()).into()),
        };
        let mut out = BufWriter::with_capacity(128 * 1024, output);
        let mut hash = Sha256::new();
        let mut copied = 0;
        while copied < size {
            let len = (size - copied).min(self.buf.len() as u64) as usize;
            if let Err(e) = src.read_exact(&mut self.buf[..len]) {
                drop(out);
                fs::remove_file(target)?;
                return self.skip(v, path, &format!("Could not read full file: {e}"));
            }
            out.write_all(&self.buf[..len])?;
            hash.update(&self.buf[..len]);
            copied += len as u64;
            self.progress(copied)?;
        }
        out.flush()?;
        if let Some(t) = modified {
            if (1601..=9999).contains(&chrono::Datelike::year(&t)) {
                out.get_ref().set_modified(t.into())?;
            }
        }
        self.available = self.available.saturating_sub(size.max(4096));
        self.files += 1;
        self.batch_files += 1;
        self.batch_bytes += size;
        self.bytes += size;
        v.files += 1;
        v.bytes += size;
        writeln!(
            self.log,
            "{}",
            serde_json::json!({"path":path,"bytes":size,"sha256":format!("{:x}",hash.finalize()),"source_modified_utc":modified.map(|t|t.to_rfc3339()),"source_modified_local":local,"recovery":provenance.as_ref().filter(|_|!is_stream),"stream":provenance.as_ref().filter(|_|is_stream)})
        )?;
        Ok(())
    }
    pub fn volume(&mut self, v: &mut Volume, mut view: View) -> Result<()> {
        self.phase = "extract";
        self.live_entries = 0;
        self.checked = 0;
        let root = PathBuf::from(&v.folder);
        self.folder(v, &root)?;
        match v.filesystem.as_str() {
            "FAT" => {
                let fs = fatfs::FileSystem::new(
                    view,
                    fatfs::FsOptions::new().update_accessed_date(false),
                )?;
                v.filesystem = format!("{:?}", fs.fat_type()).to_ascii_uppercase();
                self.fat(v, &root, fs.root_dir())?;
            }
            "ext4 (128-byte inodes)" => {
                let fs = ext4::SuperBlock::new(view)?;
                self.short_inodes(v, &root, &fs, fs.root()?)?;
            }
            "ext" => {
                let fs = ext4_view::Ext4::load(Box::new(view))?;
                self.ext(v, &root, &fs, "/")?;
            }
            "APFS" | "HFS+" | "HFSX" | "exFAT" => {
                let mut dir = Directory::from_view(v, view, 0)?;
                self.native_folder(v, &root, &mut dir, &mut Vec::new(), &mut HashSet::new())?;
            }
            "NTFS" => {
                let mut fs = Ntfs::new(&mut view)?;
                if fs.size() > view.size {
                    return Err("NTFS volume is truncated.".into());
                }
                fs.read_upcase_table(&mut view)?;
                let top = fs.root_directory(&mut view)?;
                let mut seen = HashSet::from([top.file_record_number()]);
                let mut compressed = None;
                self.ntfs(v, &root, &fs, &mut view, top, &mut seen, &mut compressed)?;
            }
            _ => return Err("Unsupported volume".into()),
        }
        self.log.flush()?;
        Ok(())
    }

    fn fat(&mut self, v: &mut Volume, parent: &Path, dir: fatfs::Dir<'_, View>) -> Result<()> {
        for entry in dir.iter() {
            let entry = entry?;
            let Some(path) = self.path(v, parent, &entry.file_name())? else {
                continue;
            };
            if entry.is_dir() {
                if self.folder(v, &path)? {
                    self.fat(v, &path, entry.to_dir())?
                }
            } else if entry.is_file() {
                // FAT uses a local clock with no timezone. Do not invent an offset.
                let m = entry.modified();
                let local = format!(
                    "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
                    m.date.year, m.date.month, m.date.day, m.time.hour, m.time.min, m.time.sec
                );
                self.file(v, &path, entry.len(), entry.to_file(), None, Some(local))?;
            }
        }
        Ok(())
    }

    fn short_inodes(
        &mut self,
        v: &mut Volume,
        parent: &Path,
        fs: &ext4::SuperBlock<View>,
        dir: ext4::Inode,
    ) -> Result<()> {
        if dir.stat.size > 64 * 1024 * 1024 {
            return Err("Oversized ext4 directory.".into());
        }
        let ext4::Enhanced::Directory(entries) = fs.enhance(&dir)? else {
            return Err("Invalid ext4 directory.".into());
        };
        for entry in entries {
            let Some(path) = self.path(v, parent, &entry.name)? else {
                continue;
            };
            let node = fs.load_inode(entry.inode)?;
            match node.stat.extracted_type {
                ext4::FileType::Directory => {
                    if self.folder(v, &path)? {
                        self.short_inodes(v, &path, fs, node)?
                    }
                }
                ext4::FileType::RegularFile => {
                    let t = &node.stat.mtime;
                    let modified =
                        DateTime::from_timestamp(t.epoch_secs as i32 as i64, t.nanos.unwrap_or(0));
                    self.file(v, &path, node.stat.size, fs.open(&node)?, modified, None)?;
                }
                _ => self.skip(v, &path, "Link or special file")?,
            }
        }
        Ok(())
    }

    fn ext(
        &mut self,
        v: &mut Volume,
        parent: &Path,
        fs: &ext4_view::Ext4,
        dir: &str,
    ) -> Result<()> {
        for entry in fs.read_dir(dir)? {
            let entry = entry?;
            let Some(path) = self.path(v, parent, entry.file_name().as_str().unwrap_or(""))? else {
                continue;
            };
            let meta = entry.metadata()?;
            let sub = format!("{}{}/", dir, entry.file_name().as_str()?);
            if meta.is_dir() {
                if self.folder(v, &path)? {
                    self.ext(v, &path, fs, &sub)?
                }
            } else if meta.file_type().is_regular_file() {
                let t = meta.modified();
                let source = fs.open(sub.trim_end_matches('/'))?;
                self.file(
                    v,
                    &path,
                    meta.len(),
                    source,
                    DateTime::from_timestamp(t.seconds(), t.nanoseconds()),
                    None,
                )?;
            } else {
                self.skip(v, &path, "Link or special file")?;
            }
        }
        Ok(())
    }

    fn native_folder(
        &mut self,
        v: &mut Volume,
        parent: &Path,
        dir: &mut Directory,
        trail: &mut Vec<usize>,
        seen: &mut HashSet<u64>,
    ) -> Result<()> {
        dir.load(trail)?;
        // Keep the parent's names only while looking up the immediate children.
        // Descend after the last file so the directory is opened once per folder.
        let mut subdirs = Vec::new();
        for (index, name) in dir.live_names() {
            let Some(path) = self.path(v, parent, &name)? else {
                continue;
            };
            let info = dir.info(index)?;
            match info.kind {
                2 if seen.insert(info.record) => subdirs.push((index, path)),
                2 => self.skip(v, &path, "Repeated directory reference")?,
                1 => {
                    let size: u64 = info.size.try_into()?;
                    let t = chrono::DateTime::from_timestamp(info.modified, info.modified_ns)
                        .filter(|_| info.modified != 0 || info.modified_ns != 0);
                    let times = if v.filesystem == "exFAT" {
                        (None, t.map(|dt| dt.format("%Y-%m-%d %H:%M:%S").to_string()))
                    } else {
                        (t, None)
                    };
                    self.write_file(
                        v,
                        &path,
                        size,
                        FileData {
                            dir,
                            index,
                            size,
                            offset: 0,
                        },
                        times,
                        None,
                    )?;
                }
                _ => self.skip(v, &path, "Link, special file or missing metadata")?,
            }
        }
        for (index, path) in subdirs {
            trail.push(index);
            if let Err(e) = dir.load(trail) {
                self.skip(v, &path, &e.to_string())?;
            } else if self.folder(v, &path)? {
                self.native_folder(v, &path, dir, trail, seen)?;
            }
            trail.pop();
        }
        Ok(())
    }

    fn ntfs(
        &mut self,
        v: &mut Volume,
        parent: &Path,
        fs: &Ntfs,
        view: &mut View,
        dir: NtfsFile<'_>,
        seen: &mut HashSet<u64>,
        compressed: &mut Option<Directory>,
    ) -> Result<()> {
        let index = dir.directory_index(view)?;
        let mut iter = index.entries();
        while let Some(entry) = iter.next(view) {
            let entry = entry?;
            let key = entry.key().ok_or("Missing NTFS index key")??;
            if key.namespace() == NtfsFileNamespace::Dos {
                continue;
            }
            let name = key.name().to_string().unwrap_or_default();
            let Some(path) = self.path(v, parent, &name)? else {
                continue;
            };
            let reference = entry.file_reference();
            let id = reference.file_record_number();
            // Keep $MFT and $Extend, avoiding recursive system metadata such as $BadClus.
            if id < 16 && !matches!(id, 0 | 11) {
                self.skip(v, &path, "NTFS system metadata")?;
                continue;
            }
            let file = match entry.to_file(fs, view) {
                Ok(f)
                    if f.sequence_number() == reference.sequence_number()
                        && f.flags().contains(NtfsFileFlags::IN_USE) =>
                {
                    f
                }
                _ => {
                    self.skip(v, &path, "Unreadable or stale NTFS file reference")?;
                    continue;
                }
            };
            let Ok(info) = file.info() else {
                self.skip(v, &path, "Missing NTFS standard information")?;
                continue;
            };
            let flags = info.file_attributes();
            if flags.intersects(Flags::REPARSE_POINT | Flags::DEVICE | Flags::OFFLINE) {
                self.skip(v, &path, "Reparse point, device or offline file")?;
                continue;
            }
            if flags.intersects(Flags::ENCRYPTED) {
                self.skip(v, &path, "Encrypted NTFS file")?;
                continue;
            }
            let stamp = info.modification_time().nt_timestamp();
            let modified = DateTime::from_timestamp(
                (stamp / 10_000_000) as i64 - 11_644_473_600,
                ((stamp % 10_000_000) * 100) as u32,
            )
            .filter(|_| stamp != 0);
            let journal = name.eq_ignore_ascii_case("$UsnJrnl") && parent.ends_with("$Extend");
            let mut attrs = file.attributes();
            let mut found = false;
            while let Some(item) = attrs.next(view) {
                let item = match item {
                    Ok(x) => x,
                    Err(e) => {
                        self.skip(v, &path, &format!("Unreadable NTFS attribute: {e}"))?;
                        break;
                    }
                };
                let Ok(attr) = item.to_attribute() else {
                    self.skip(v, &path, "Unreadable NTFS attribute")?;
                    continue;
                };
                if !matches!(attr.ty(), Ok(NtfsAttributeType::Data)) {
                    continue;
                }
                let Some(stream) = attr.name().ok().and_then(|n| n.to_string().ok()) else {
                    self.skip(v, &path, "Invalid NTFS stream name")?;
                    continue;
                };
                let main = stream.is_empty();
                let usn = journal && stream.eq_ignore_ascii_case("$J");
                if main && (file.is_directory() || journal) {
                    continue;
                }
                found |= main || usn;
                if attr.flags().contains(NtfsAttributeFlags::ENCRYPTED) {
                    self.skip(v, &path, "Encrypted NTFS stream")?;
                    continue;
                }
                let size = attr.value_length();
                let source = if main {
                    None
                } else {
                    Some(serde_json::json!({
                        "method":"ntfs_stream","source_path":path,"record":id,"name":stream,"attribute":attr.instance()
                    }))
                };
                let dest = if usn {
                    path.with_file_name("$UsnJrnl-$J")
                } else if main {
                    path.clone()
                } else {
                    self.visit_live(v)?;
                    let folder = PathBuf::from("Streams").join(&v.folder).join(format!(
                        "Record-{id}-{}-{}",
                        attr.instance(),
                        self.live_entries
                    ));
                    if !self.scan {
                        fs::create_dir_all(self.stage.join("data").join(&folder))?;
                    }
                    let leaf = if safe_name(&stream) && stream.len() <= 140 {
                        stream.as_str()
                    } else {
                        "stream.bin"
                    };
                    folder.join(leaf)
                };
                if attr.flags().contains(NtfsAttributeFlags::COMPRESSED) {
                    if compressed.is_none() {
                        *compressed = Directory::from_view(v, view.clone(), 0).ok();
                    }
                    let Some(dir) = compressed.as_ref() else {
                        self.skip(v, &dest, "Compressed NTFS reader unavailable")?;
                        continue;
                    };
                    let Ok(c_name) = std::ffi::CString::new(stream) else {
                        self.skip(v, &dest, "Invalid stream name")?;
                        continue;
                    };
                    let mut data = std::ptr::null();
                    let owner = unsafe {
                        tsk_reader::vh_ntfs_data(
                            dir.handle,
                            id,
                            file.sequence_number(),
                            c_name.as_ptr(),
                            size.try_into()?,
                            &mut data,
                        )
                    };
                    if owner.is_null() {
                        self.skip(v, &dest, "Compressed NTFS data unavailable")?;
                        continue;
                    }
                    self.write_file(
                        v,
                        &dest,
                        size,
                        Compressed {
                            owner,
                            attr: data,
                            offset: 0,
                        },
                        (modified, None),
                        source,
                    )?;
                } else {
                    let Ok(value) = attr.value(view) else {
                        self.skip(v, &dest, "Unreadable NTFS stream")?;
                        continue;
                    };
                    self.write_file(
                        v,
                        &dest,
                        size,
                        value.attach(&mut *view),
                        (modified, None),
                        source,
                    )?;
                }
            }
            if file.is_directory() {
                if !seen.insert(id) {
                    self.skip(v, &path, "Repeated directory reference")?;
                    continue;
                }
                if self.folder(v, &path)? {
                    self.ntfs(v, &path, fs, view, file, seen, compressed)?
                }
            } else if !found {
                self.skip(v, &path, "Missing or unreadable default data stream")?;
            }
        }
        Ok(())
    }
}

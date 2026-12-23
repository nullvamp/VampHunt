//! TSK reads the same bounded, read-only partition as live extraction. Its
//! directory walk never chooses paths on the host or writes into a live tree.
use super::{
    carve,
    extract::{safe_name, Export},
    layout::View,
    Result, Volume,
};
use positioned_io::ReadAt;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    ffi::{c_char, c_void, CStr},
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Serialize, Deserialize, Default)]
#[serde(default)]
pub(crate) struct Options {
    pub deleted: bool,
    pub unallocated: bool,
    pub artifacts_only: bool,
}
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Coverage {
    pub requested: Options,
    pub deleted_files: u64,
    pub metadata_only: u64,
    pub free_bytes: u64,
    pub chunks: u64,
    pub carved: u64,
    pub warnings: Vec<String>,
}
struct Sink<'a, 'stage> {
    out: &'a mut Export<'stage>,
    volume: &'a mut Volume,
    view: &'a View,
    error: Option<Box<dyn std::error::Error + Send + Sync>>,
    buffer: Vec<u8>,
}
struct Stream(*const c_void, i64);
impl Read for Stream {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        // The borrowed TSK attribute is valid only during deleted_file.
        let n = unsafe { tsk_reader::vh_attr_read(self.0, self.1, b.as_mut_ptr(), b.len()) };
        if n < 0 || n as usize > b.len() {
            return Err(io::Error::other("Incomplete deleted file"));
        }
        self.1 += n;
        Ok(n as usize)
    }
}

impl Sink<'_, '_> {
    fn save(
        &mut self,
        path: &Path,
        size: u64,
        reader: impl Read,
        info: serde_json::Value,
    ) -> Result<bool> {
        let before = self.out.files;
        fs::create_dir_all(self.out.stage.join("data").join(path.parent().unwrap()))?;
        self.out.write_file(
            self.volume,
            path,
            size,
            reader,
            Default::default(),
            Some(info),
        )?;
        Ok(self.out.files > before)
    }
    fn deleted(
        &mut self,
        dir: &str,
        name: &str,
        id: u64,
        size: i64,
        attr: *const c_void,
        first: i64,
        reason: Option<&str>,
    ) -> Result<()> {
        // A deleted name can be a metadata-only record. Count it even when
        // there are no file bytes to copy and no write progress callbacks.
        self.out.checked += 1;
        self.out.progress(0)?;
        let volume = &self.volume;
        let mut info = json!({"method":"deleted","volume":volume.folder,"record":id,"source_path":format!("{dir}{name}"),
            "reported_bytes":u64::try_from(size).ok(),"first_volume_offset":u64::try_from(first).ok(),
            "first_disk_offset":u64::try_from(first).ok().and_then(|v|volume.offset.checked_add(v)),
            "basis":if volume.filesystem.starts_with("FAT") || volume.filesystem=="exFAT" {"FAT reconstruction"} else {"filesystem record"}});
        if attr.is_null() || size <= 0 {
            info["skipped"] = json!(reason.unwrap_or("Missing data"));
            writeln!(self.out.log, "{}", info)?;
            self.volume.recovery.metadata_only += 1;
            return Ok(());
        }
        unsafe extern "C" fn run(ctx: *mut c_void, file: u64, start: u64, len: u64) {
            let runs = &mut *ctx.cast::<Vec<serde_json::Value>>();
            runs.push(json!({"file_offset":file,"volume_offset":start,"bytes":len}));
        }
        let mut runs: Vec<serde_json::Value> = Vec::new();
        let n = unsafe { tsk_reader::vh_runs(attr, std::ptr::from_mut(&mut runs).cast(), run) };
        if n > 0 {
            info["fragments"] = json!(runs);
            info["fragment_count"] = json!(n);
        } else if n < 0 {
            info["fragment_map_incomplete"] = json!(true);
        }
        // A unique directory protects against reused names and untrusted paths.
        let leaf = if safe_name(name) && name.len() <= 160 {
            name
        } else {
            "unnamed.bin"
        };
        let path = PathBuf::from("Recovered")
            .join(&volume.folder)
            .join(format!("Record-{id}-{}", self.out.checked))
            .join(leaf);
        if self.save(&path, size as u64, Stream(attr, 0), info)? {
            self.volume.recovery.deleted_files += 1;
        } else {
            self.volume.recovery.metadata_only += 1;
        }
        Ok(())
    }
    fn extent(&mut self, start: u64, len: u64) -> Result<()> {
        let end = start
            .checked_add(len)
            .filter(|e| *e <= self.view.size)
            .ok_or("Free blocks outside the partition")?;
        const STEP: u64 = 8 * 1024 * 1024;
        const OVERLAP: u64 = 64 * 1024;
        let mut buf = std::mem::take(&mut self.buffer);
        let mut offset = start;
        let mut carver = carve::Carver::default();
        while offset < end {
            let next = offset.saturating_add(STEP).min(end);
            let base = offset.saturating_sub(OVERLAP).max(start);
            buf.resize((next - base) as usize, 0);
            self.view.read_exact_at(base, &mut buf)?;
            let path = PathBuf::from("Unallocated")
                .join(&self.volume.folder)
                .join(format!("offset-{base:016x}.vhfree"));
            let info = json!({"method":"unallocated","volume":self.volume.folder,"volume_offset":base,
                "disk_offset":self.volume.offset+base,"overlap_bytes":offset-base});
            if !self.save(&path, buf.len() as u64, &buf[..], info)? {
                return Err("Could not save all unallocated blocks.".into());
            }
            self.volume.recovery.chunks += 1;
            self.out.checked = self.volume.recovery.chunks;
            self.volume.recovery.free_bytes += next - offset;
            carver.feed(offset,&buf[(offset-base) as usize..],|pos,ext,data|{
                let path=PathBuf::from("Carved").join(&self.volume.folder).join(format!("offset-{pos:016x}.{ext}"));
                let info=json!({"method":"carved","volume":self.volume.folder,"volume_offset":pos,"disk_offset":self.volume.offset+pos,"format":ext});
                if self.save(&path,data.len() as u64,data,info)? {self.volume.recovery.carved+=1;}
                Ok(())
            })?;
            offset = next;
        }
        self.buffer = buf;
        Ok(())
    }
}

// SAFETY: the callbacks are synchronous and single-threaded. read_at borrows
// only the immutable View, never the mutable Sink that can cause a nested read.
pub(super) unsafe extern "C" fn read_at(
    ctx: *mut c_void,
    off: i64,
    buf: *mut u8,
    len: usize,
) -> i64 {
    let v = &*ctx.cast::<View>();
    if off < 0 || off as u64 > v.size || buf.is_null() {
        return -1;
    }
    let n = (v.size - off as u64).min(len as u64) as usize;
    // The native reader can supply an uninitialized buffer.
    std::ptr::write_bytes(buf, 0, n);
    if v.read_exact_at(off as u64, std::slice::from_raw_parts_mut(buf, n))
        .is_err()
    {
        return -1;
    }
    n as i64
}
unsafe extern "C" fn record(
    ctx: *mut c_void,
    dir: *const c_char,
    name: *const c_char,
    id: u64,
    size: i64,
    attr: *const c_void,
    first: i64,
    reason: *const c_char,
) -> i32 {
    let s = &mut *ctx.cast::<Sink>();
    if s.out.checked >= super::directory_budget(s.view.size) {
        s.volume.recovery.warnings.push(format!(
            "Deleted file search stopped after {} records. The directory count exceeds the expected range for this volume. Earlier results were saved.",
            s.out.checked
        ));
        return 1;
    }
    let reason = (!reason.is_null()).then(|| CStr::from_ptr(reason).to_string_lossy());
    let r = s.deleted(
        &CStr::from_ptr(dir).to_string_lossy(),
        &CStr::from_ptr(name).to_string_lossy(),
        id,
        size,
        attr,
        first,
        reason.as_deref(),
    );
    if let Err(e) = r {
        s.error = Some(e);
        return 1;
    }
    0
}
unsafe extern "C" fn extent(ctx: *mut c_void, start: u64, len: u64) -> i32 {
    let s = &mut *ctx.cast::<Sink>();
    // Fragmentation changes the chunk count, never the number of usable
    // bytes. Overlap for YARA is excluded from free_bytes.
    if len == 0 || len > s.view.size.saturating_sub(s.volume.recovery.free_bytes) {
        s.volume.recovery.warnings.push(
            "Free space search stopped because the allocation map exceeds the volume size. Earlier results were saved.".into(),
        );
        return 1;
    }
    if let Err(e) = s.extent(start, len) {
        s.error = Some(e);
        return 1;
    }
    0
}

pub(super) fn run(
    out: &mut Export,
    volume: &mut Volume,
    view: View,
    options: Options,
) -> Result<()> {
    if !options.deleted && !options.unallocated {
        return Ok(());
    }
    volume.recovery.requested = options;
    let kind = volume.reader_kind()?;
    if kind == 5 && options.deleted {
        volume.recovery.warnings.push(
            "APFS lists live entries only. Deleted filenames are unavailable in this view.".into(),
        );
        if !options.unallocated {
            return Ok(());
        }
    }
    // Each native walk can stop independently. In particular, a damaged
    // directory tree must not suppress a requested free-space search.
    if options.deleted && kind != 5 {
        walk(out, volume, &view, kind, true)?;
    }
    if options.unallocated {
        walk(out, volume, &view, kind, false)?;
    }
    Ok(())
}

fn walk(
    out: &mut Export,
    volume: &mut Volume,
    view: &View,
    kind: i32,
    deleted: bool,
) -> Result<()> {
    out.phase = if deleted { "recover" } else { "free" };
    out.checked = 0;
    super::progress(out.stage, out.phase, out.bytes, 0, out.files)?;
    let mut s = Sink {
        out,
        volume,
        view,
        error: None,
        buffer: Vec::new(),
    };
    let status = unsafe {
        tsk_reader::vh_recover(
            std::ptr::from_ref(view).cast_mut().cast(),
            view.size.try_into()?,
            kind,
            s.volume.apfs_block.unwrap_or_default(),
            read_at,
            std::ptr::from_mut(&mut s).cast(),
            deleted.then_some(record),
            (!deleted).then_some(extent),
        )
    };
    if let Some(e) = s.error {
        return Err(e);
    }
    let warnings = &mut s.volume.recovery.warnings;
    if status < 0 {
        warnings.push(if deleted {
            "Deleted file search could not open the filesystem.".into()
        } else {
            "Free space search could not open the filesystem.".into()
        })
    } else {
        if status & 1 != 0 {
            warnings.push("Deleted file search was incomplete.".into())
        }
        if status & 2 != 0 {
            warnings.push("Free space search was incomplete.".into())
        }
    }
    s.out.log.flush()?;
    Ok(())
}

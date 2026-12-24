//! One locked handle per source file, held until the staged extraction is complete.
//! Readers receive independent cursors. No descriptor is allowed to open a device,
//! network location or a path outside the selected collection.
use super::{extension, extract::safe_name, progress, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Read, Seek, SeekFrom},
    ops::ControlFlow,
    path::{Path, PathBuf},
    time::{Instant, SystemTime},
};
use vmdk::ReadSeek;

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Part {
    pub name: String,
    pub role: String,
    pub bytes: u64,
    pub sha256: String,
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Verification {
    pub media_sha256: String,
    pub embedded_match: Option<bool>,
    pub acquisition_errors: u64,
}
pub(super) struct Container {
    pub reader: Box<dyn ReadSeek>,
    pub format: String,
    pub size: u64,
    pub sector_size: u64,
}
struct Locked {
    file: File,
    path: PathBuf,
    role: String,
    len: u64,
    modified: SystemTime,
}
pub(super) struct Inputs {
    root: PathBuf,
    files: Vec<Locked>,
    pub verification: Option<Verification>,
}
fn locked(path: &Path) -> Result<File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(1);
    }
    Ok(options.open(path)?)
}
impl Inputs {
    pub fn new(path: &Path) -> Result<Self> {
        let mut set = Self {
            root: path
                .parent()
                .ok_or("Select an image file.")?
                .canonicalize()?,
            files: vec![],
            verification: None,
        };
        set.add(path, "Selected image")?;
        Ok(set)
    }
    fn add(&mut self, path: &Path, role: &str) -> Result<()> {
        if self.files.len() >= 16384 {
            return Err("Too many files in this disk set.".into());
        }
        let path = path.canonicalize()?;
        if !path.starts_with(&self.root) || !path.is_file() {
            return Err("Disk part outside the selected collection.".into());
        }
        if self.files.iter().any(|f| f.path == path) {
            return Err(
                format!("Repeated or circular disk reference to {}", path.display()).into(),
            );
        }
        let file = locked(&path)?;
        let meta = file.metadata()?;
        self.files.push(Locked {
            file,
            path,
            role: role.to_string(),
            len: meta.len(),
            modified: meta.modified()?,
        });
        Ok(())
    }
    // Snapshots copied off a hypervisor often still name the original host path.
    // Only use the local copy beside the child. Callers must check its ID and size.
    pub fn parent_disk(
        &mut self,
        owner: &Path,
        hint: &str,
        extensions: &[&str],
        role: &str,
    ) -> Result<PathBuf> {
        let parts = || hint.split(['\\', '/']);
        let name = if parts().any(|s| s.is_empty() || s == ".." || s.contains(':')) {
            parts().next_back().unwrap_or_default()
        } else {
            hint
        };
        self.companion(owner, name, extensions, role)
    }
    pub fn companion(
        &mut self,
        owner: &Path,
        name: &str,
        extensions: &[&str],
        role: &str,
    ) -> Result<PathBuf> {
        let mut p = owner
            .parent()
            .ok_or("Missing disk folder")?
            .canonicalize()?;
        let name = name.trim();
        let invalid = || {
            format!("{role} points outside the image folder or uses an unsafe name. Keep the disk set together using relative filenames.")
        };
        if !extensions.contains(&extension(Path::new(name)).as_str()) {
            return Err(invalid().into());
        }
        let missing = || {
            format!("Missing {role} “{name}”. Keep the complete disk set together and select the newest image or first segment.")
        };
        for component in name.split(['\\', '/']) {
            if component == "." {
                continue;
            }
            if !safe_name(component) {
                return Err(invalid().into());
            }
            p.push(component);
            let meta = p.symlink_metadata().map_err(|_| missing())?;
            if meta.file_type().is_symlink() {
                return Err(invalid().into());
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if meta.file_attributes() & 0x400 != 0 {
                    return Err(invalid().into());
                }
            }
        }
        let p = p.canonicalize().map_err(|_| missing())?;
        self.add(&p, role)?;
        Ok(p)
    }
    pub fn open(&mut self, path: &Path, stage: &Path) -> Result<Container> {
        self.container(path, Some(stage))
    }

    // A preview opens the same locked sources, without a full acquisition pass.
    pub fn preview(&mut self, path: &Path) -> Result<Container> {
        self.container(path, None)
    }

    fn container(&mut self, path: &Path, stage: Option<&Path>) -> Result<Container> {
        let file = locked(path)?;
        let size = file.metadata()?.len();
        let mut h = [0u8; 8];
        (&file)
            .read_exact(&mut h)
            .map_err(|_| "Disk image is too short.")?;
        let ext = extension(path);
        match ext.as_str() {
            "e01" | "ex01" => self.ewf(path, stage, ext == "ex01"),
            "vhd" | "avhd" => super::hyperv::legacy(self, path),
            "vhdx" | "avhdx" => super::hyperv::modern(self, path),
            "vmdk" => super::vmware::open(self, path),
            _ if h.starts_with(b"KDMV") || h.starts_with(b"# Disk D") => {
                super::vmware::open(self, path)
            }
            _ if &h == b"vhdxfile" => super::hyperv::modern(self, path),
            _ if &h == b"conectix" => super::hyperv::legacy(self, path),
            _ if h.starts_with(b"EVF") => Err("Choose the first .E01 or .Ex01 segment.".into()),
            _ => {
                (&file).rewind()?;
                Ok(Container {
                    reader: Box::new(file),
                    size,
                    format: "Raw".into(),
                    sector_size: 512,
                })
            }
        }
    }

    fn ewf(&mut self, path: &Path, stage: Option<&Path>, v2: bool) -> Result<Container> {
        let stem = path
            .file_stem()
            .ok_or("Missing segment name")?
            .to_string_lossy();
        let mut readers = vec![(path.to_owned(), locked(path)?)];
        let mut siblings = Vec::new();
        for item in fs::read_dir(&self.root)? {
            let item = item?;
            let p = item.path();
            if !p
                .file_stem()
                .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case(&stem))
            {
                continue;
            }
            let ext = extension(&p);
            if let Some(idx) = segment_number(&ext, v2) {
                if idx > 1 {
                    siblings.push((idx, ext, p));
                }
            }
        }
        siblings.sort();
        for (idx, ext, p) in siblings {
            // EAA and later can coincide with unrelated extensions, e.g. .exe.
            if idx >= 100 {
                // A missing tail is also detected by the EWF reader (no final segment).
                if idx > readers.len() + 1 {
                    break;
                }
                if !p.symlink_metadata()?.is_file() {
                    continue;
                }
                let mut magic = [0u8; 8];
                if locked(&p)?.read_exact(&mut magic).is_err() || !magic.starts_with(b"EVF") {
                    continue;
                }
            }
            if idx != readers.len() + 1 {
                return Err(format!(
                    "Expected EWF segment {} before {}. Check for a missing or duplicate part.",
                    readers.len() + 1,
                    p.display()
                )
                .into());
            }
            let name = p
                .file_name()
                .ok_or("Missing segment name")?
                .to_string_lossy();
            let part = self.companion(path, &name, &[&ext], "EWF segment")?;
            readers.push((part.clone(), locked(&part)?));
        }
        let options =
            ewf_image::OpenOptions::default().with_chunk_cache_size_bytes(16 * 1024 * 1024);
        let image = ewf_image::Image::open_readers_with_options(readers, options)
            .map_err(|e| format!("Cannot read the EWF set. Check that all segments belong together and are present. {e}"))?;
        let size = image.media_size();
        if !(512..=64 << 40).contains(&size) {
            return Err("Invalid EWF media size.".into());
        }
        let sector_size = image.bytes_per_sector().unwrap_or(512);
        if !matches!(sector_size, 512 | 1024 | 2048 | 4096) {
            return Err("Unsupported EWF sector size.".into());
        }
        if let Some(stage) = stage {
            progress(stage, "verify", 0, size, 0)?;
            let mut tick = Instant::now();
            let report = image
                .verify_with_progress(&ewf_image::VerifyOptions::default(), |p| {
                    if tick.elapsed().as_millis() >= 350 {
                        let _ = progress(stage, "verify", p.bytes_processed, size, 0);
                        tick = Instant::now();
                    }
                    ControlFlow::Continue(())
                })
                .map_err(|e| format!("EWF media verification failed. {e}"))?;
            if report.references_match() == Some(false) || report.bytes_verified != size {
                return Err("EWF media verification failed. The decoded bytes do not match the acquisition record.".into());
            }
            self.verification = Some(Verification {
                media_sha256: report
                    .hashes
                    .sha256
                    .iter()
                    .map(|x| format!("{x:02x}"))
                    .collect(),
                embedded_match: report.references_match(),
                acquisition_errors: image
                    .acquisition_errors()
                    .iter()
                    .map(|r| r.sector_count)
                    .fold(0, u64::saturating_add),
            });
        }
        Ok(Container {
            reader: Box::new(image.cursor()),
            size,
            format: if v2 { "Ex01" } else { "E01" }.into(),
            sector_size,
        })
    }

    pub fn hash(&mut self, stage: &Path) -> Result<Vec<Part>> {
        let total = self
            .files
            .iter()
            .try_fold(0u64, |acc, f| acc.checked_add(f.len))
            .ok_or("Image size overflow")?;
        progress(stage, "hash", 0, total, 0)?;
        let mut done = 0;
        let mut tick = Instant::now();
        let mut buf = vec![0u8; 1024 * 1024];
        let mut parts = vec![];
        for input in &mut self.files {
            input.file.seek(SeekFrom::Start(0))?;
            let mut digest = Sha256::new();
            let mut bytes = 0;
            loop {
                let n = input.file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                digest.update(&buf[..n]);
                bytes += n as u64;
                done += n as u64;
                if tick.elapsed().as_millis() >= 350 {
                    progress(stage, "hash", done, total, 0)?;
                    tick = Instant::now();
                }
            }
            if bytes != input.len {
                return Err("The disk set changed during import.".into());
            }
            parts.push(Part {
                name: input
                    .path
                    .strip_prefix(&self.root)?
                    .to_string_lossy()
                    .into_owned(),
                role: input.role.clone(),
                bytes,
                sha256: format!("{:x}", digest.finalize()),
            });
        }
        Ok(parts)
    }
    // Detect a changed selection between preview and a new reader opening the same path.
    // This is a metadata check, never an acquisition hash.
    pub(super) fn selection_stamp(&self) -> String {
        let mut digest = Sha256::new();
        for part in &self.files {
            let name = part.path.as_os_str().as_encoded_bytes();
            digest.update((name.len() as u64).to_le_bytes());
            digest.update(name);
            digest.update(part.len.to_le_bytes());
            let nanos = part.modified.duration_since(SystemTime::UNIX_EPOCH)
                .map(|t| t.as_nanos() as i128)
                .unwrap_or_else(|e| -(e.duration().as_nanos() as i128));
            digest.update(nanos.to_le_bytes());
        }
        format!("{:x}", digest.finalize())
    }
    pub fn check_unchanged(&self) -> Result<()> {
        for item in &self.files {
            let end = item.file.metadata()?;
            if item.len != end.len() || item.modified != end.modified()? {
                return Err(format!(
                    "The disk image changed during import. Use a stable offline copy of {}.",
                    item.path.display()
                )
                .into());
            }
        }
        Ok(())
    }
}

fn segment_number(ext: &str, v2: bool) -> Option<usize> {
    let b = if v2 { ext.strip_prefix('e')? } else { ext }.as_bytes();
    let &[prefix, a, b] = b else { return None };
    let first = if v2 { b'x' } else { b'e' };
    if !(first..=b'z').contains(&prefix) {
        return None;
    }
    if a.is_ascii_digit() && b.is_ascii_digit() && prefix == first {
        return Some(((a - b'0') * 10 + b - b'0') as usize);
    }
    if !a.is_ascii_lowercase() || !b.is_ascii_lowercase() {
        return None;
    }
    Some(100 + (prefix - first) as usize * 676 + (a - b'a') as usize * 26 + (b - b'a') as usize)
}

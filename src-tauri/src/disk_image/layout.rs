//! Address the virtual disk, then give each filesystem a bounded view of its partition.
use super::{Result, Volume};
use std::{
    cell::RefCell,
    io::{self, Read, Seek, SeekFrom, Write},
    rc::Rc,
};
use vmdk::ReadSeek;

type Medium = Rc<RefCell<Box<dyn ReadSeek>>>;
pub struct Disk {
    pub format: String,
    pub size: u64,
    pub layout: &'static str,
    pub volumes: Vec<Volume>,
    medium: Medium,
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}

fn sector(disk: &mut dyn ReadSeek, offset: u64) -> Result<[u8; 512]> {
    disk.seek(SeekFrom::Start(offset))?;
    let mut buf = [0; 512];
    disk.read_exact(&mut buf)?;
    Ok(buf)
}

fn filesystem(disk: &mut dyn ReadSeek, start: u64, size: u64) -> Result<&'static str> {
    let header = sector(disk, start)?;
    let oem = &header[3..11];
    if oem == b"NTFS    " {
        return Ok("NTFS");
    }
    if oem == b"-FVE-FS-" {
        return Ok("BitLocker");
    }
    if oem == b"EXFAT   " {
        return Ok("exFAT");
    }
    if &header[..6] == b"LUKS\xba\xbe" {
        return Ok("LUKS");
    }
    if &header[32..36] == b"NXSB" {
        return Ok("APFS");
    }
    if &header[510..] == [85, 170]
        && matches!(header[0], 0xeb | 0xe9)
        && (&header[54..57] == b"FAT" || &header[82..85] == b"FAT")
    {
        return Ok("FAT");
    }
    if size >= 1536 {
        let sb = sector(disk, start + 1024)?;
        if &sb[..4] == b"H+\x00\x04" {
            return Ok("HFS+");
        }
        if &sb[..4] == b"HX\x00\x05" {
            return Ok("HFSX");
        }
        if sb[56..58] == [0x53, 0xef] {
            let blocks = u32_at(&sb, 4) as u64 | (u32_at(&sb, 336) as u64) << 32;
            let shift = u32_at(&sb, 24);
            let per = u32_at(&sb, 32) as u64;
            if shift > 6
                || per == 0
                || blocks > size / (1024 << shift)
                || blocks.div_ceil(per) > 1_000_000
            {
                return Err("Invalid or truncated ext filesystem.".into());
            }
            // Short checksums on 128-byte inodes need a different reader.
            if sb[88..90] == [128, 0] && u32_at(&sb, 100) & 0x400 != 0 {
                if u32_at(&sb, 96) & 4 != 0 {
                    return Err("This older ext4 filesystem requires journal recovery.".into());
                }
                return Ok("ext4 (128-byte inodes)");
            }
            return Ok("ext");
        }
    }
    Ok("Unknown")
}

fn add(
    v: &mut Vec<Volume>,
    number: usize,
    sector: u64,
    lba: u64,
    count: u64,
    size: u64,
) -> Result<()> {
    if lba == 0 || count == 0 || lba.checked_add(count).is_none_or(|n| n > size / sector) {
        return Err(format!(
            "Partition {number} extends outside the image or has an invalid size."
        )
        .into());
    }
    if v.len() >= 128 {
        return Err("This image has more than 128 partitions.".into());
    }
    let offset = lba * sector;
    let length = count * sector;
    if v.iter()
        .any(|other| offset < other.offset + other.size && other.offset < offset + length)
    {
        return Err("The partition table contains overlapping volumes.".into());
    }
    v.push(Volume::new(number, offset, length));
    Ok(())
}

fn gpt(disk: &mut dyn ReadSeek, size: u64, block: u64, mut h: [u8; 512]) -> Result<Vec<Volume>> {
    let n = u32_at(&h, 12) as usize;
    let expected = u32_at(&h, 16);
    h[16..20].fill(0);
    if !(92..=512).contains(&n) || crc32fast::hash(&h[..n]) != expected || u64_at(&h, 24) != 1 {
        return Err("The GPT header is damaged or unsupported.".into());
    }
    let first = u64_at(&h, 40);
    let last = u64_at(&h, 48);
    let table = u64_at(&h, 72);
    let count = u32_at(&h, 80) as usize;
    let stride = u32_at(&h, 84) as usize;
    if !(1..=4096).contains(&count)
        || !(128..=1024).contains(&stride)
        || table < 2
        || first > last
        || last >= size / block
        || table >= first
        || (first - table) * block < (count * stride) as u64
    {
        return Err("Invalid GPT partition array.".into());
    }
    disk.seek(SeekFrom::Start(block * table))?;
    let mut entries = vec![0u8; count * stride];
    disk.read_exact(&mut entries)?;
    if crc32fast::hash(&entries) != u32_at(&h, 88) {
        return Err("GPT partition checksum failed.".into());
    }
    let mut volumes = vec![];
    for (i, e) in entries.chunks_exact(stride).enumerate() {
        if e[..16] == [0; 16] {
            continue;
        }
        let start = u64_at(e, 32);
        let end = u64_at(e, 40);
        if start < first || end > last || end < start {
            return Err("Invalid GPT partition boundaries.".into());
        }
        add(&mut volumes, i + 1, block, start, end - start + 1, size)?;
    }
    Ok(volumes)
}

fn partitions(
    disk: &mut dyn ReadSeek,
    size: u64,
    sector_size: u64,
) -> Result<(&'static str, Vec<Volume>)> {
    let mbr = sector(disk, 0)?;
    for block in [512, 4096] {
        if size >= block + 512 {
            let h = sector(disk, block)?;
            if &h[..8] == b"EFI PART" {
                return Ok(("GPT", gpt(disk, size, block, h)?));
            }
        }
    }
    let mut volumes = vec![];
    if &mbr[510..] == [85, 170]
        && &mbr[3..11] != b"NTFS    "
        && !matches!(
            filesystem(disk, 0, size)?,
            "FAT" | "BitLocker" | "exFAT" | "APFS" | "HFS+" | "HFSX"
        )
    {
        for (i, e) in mbr[446..510].chunks_exact(16).enumerate() {
            if e[4] == 0 {
                continue;
            }
            if e[4] == 0xee {
                return Err("The protective MBR has no readable GPT header.".into());
            }
            add(
                &mut volumes,
                i + 1,
                sector_size,
                u32_at(e, 8) as u64,
                u32_at(e, 12) as u64,
                size,
            )?;
            if matches!(e[4], 5 | 15 | 0x85) {
                volumes.last_mut().unwrap().filesystem = "Extended MBR".into()
            }
        }
    }
    if volumes.is_empty() {
        Ok(("Single volume", vec![Volume::new(1, 0, size)]))
    } else {
        Ok(("MBR", volumes))
    }
}

unsafe extern "C" fn apfs_member(
    ctx: *mut std::ffi::c_void,
    block: u64,
    name: *const std::ffi::c_char,
    encrypted: i32,
) {
    let members = &mut *ctx.cast::<Vec<(u64, String, bool)>>();
    let label = std::ffi::CStr::from_ptr(name)
        .to_string_lossy()
        .chars()
        .filter(|c| !c.is_control())
        .take(256)
        .collect();
    members.push((block, label, encrypted != 0));
}

impl Disk {
    pub fn open(container: super::source::Container) -> Result<Self> {
        Self::inspect(container, false)
    }
    pub fn inspect(container: super::source::Container, preview: bool) -> Result<Self> {
        let super::source::Container {
            mut reader,
            format,
            size,
            sector_size,
        } = container;
        if size < 512 || size > 64 << 40 {
            return Err("The virtual disk size is invalid or exceeds 64 TiB.".into());
        }
        let (layout, mut volumes) = match partitions(&mut *reader, size, sector_size) {
            Ok((layout, volumes)) if !preview || !volumes.is_empty() => (layout, volumes),
            result if preview => {
                // No partition boundaries can be trusted. Keep the absolute bytes
                // available without guessing a filesystem or enabling import.
                let mut whole = Volume::new(1, 0, size);
                whole.folder = "Whole disk".into();
                whole.filesystem = "Raw".into();
                whole.issue = Some(
                    result
                        .err()
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "No partitions found.".into()),
                );
                ("Raw bytes", vec![whole])
            }
            Err(e) => return Err(e),
            _ => unreachable!(),
        };
        for v in &mut volumes {
            if v.issue.is_some() {
                continue;
            }
            if v.filesystem.is_empty() {
                match filesystem(&mut *reader, v.offset, v.size) {
                    Ok(kind) => v.filesystem = kind.into(),
                    Err(e) if preview => {
                        v.filesystem = "Unknown".into();
                        v.issue = Some(e.to_string());
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            }
            if !matches!(
                v.filesystem.as_str(),
                "NTFS"
                    | "FAT"
                    | "ext"
                    | "ext4 (128-byte inodes)"
                    | "exFAT"
                    | "APFS"
                    | "HFS+"
                    | "HFSX"
            ) {
                v.issue = Some(if preview {
                    format!("No folder view for {}.", v.filesystem)
                } else {
                    format!("{} volume skipped", v.filesystem)
                })
            }
        }
        let medium = Rc::new(RefCell::new(reader));
        let mut expanded = Vec::new();
        for mut v in volumes {
            if v.filesystem == "APFS" {
                let view = View {
                    medium: medium.clone(),
                    start: v.offset,
                    size: v.size,
                    pos: 0,
                };
                let mut members: Vec<(u64, String, bool)> = Vec::new();
                let count = unsafe {
                    tsk_reader::vh_apfs_volumes(
                        std::ptr::from_ref(&view).cast_mut().cast(),
                        v.size.try_into()?,
                        super::recovery::read_at,
                        std::ptr::from_mut(&mut members).cast(),
                        apfs_member,
                    )
                };
                if count > 0 {
                    for (index, (block, name, encrypted)) in members.into_iter().enumerate() {
                        let mut member = v.clone();
                        member.folder.push_str(&format!("-APFS-{:02}", index + 1));
                        member.apfs_block = Some(block);
                        member.label = (!name.is_empty()).then_some(name);
                        if encrypted {
                            member.issue =
                                Some("Encrypted APFS volume. Use a decrypted copy.".into());
                        }
                        expanded.push(member);
                    }
                    continue;
                }
                v.issue = Some("The APFS container has no readable volume map.".into());
            }
            expanded.push(v);
        }
        let volumes = expanded;
        if !preview && !volumes.iter().any(|v| v.issue.is_none()) {
            let names = volumes
                .iter()
                .map(|v| v.issue.as_deref().unwrap_or(&v.filesystem))
                .collect::<Vec<_>>()
                .join(", ");
            return Err(format!("No supported filesystem found ({names}). Choose an unencrypted NTFS, FAT, exFAT, ext, HFS+ or APFS volume.").into());
        }
        Ok(Self {
            format,
            size,
            layout,
            volumes,
            medium,
        })
    }
    pub fn view(&self, i: usize) -> View {
        let v = &self.volumes[i];
        View {
            medium: self.medium.clone(),
            start: v.offset,
            size: v.size,
            pos: 0,
        }
    }
}

#[derive(Clone)]
pub struct View {
    medium: Medium,
    start: u64,
    pub size: u64,
    pos: u64,
}
impl positioned_io::ReadAt for View {
    fn read_at(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
        let count = buf.len().min(self.size.saturating_sub(pos) as usize);
        if count == 0 {
            return Ok(0);
        }
        let mut reader = self.medium.borrow_mut();
        reader.seek(SeekFrom::Start(self.start + pos))?;
        reader.read(&mut buf[..count])
    }
}
impl Read for View {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = positioned_io::ReadAt::read_at(self, self.pos, buf)?;
        self.pos += n as u64;
        Ok(n)
    }
}
impl Seek for View {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let next = match pos {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
            SeekFrom::End(d) => self.size.checked_add_signed(d),
        };
        self.pos = next
            .filter(|p| *p <= self.size)
            .ok_or_else(|| io::Error::other("Seek outside image partition"))?;
        Ok(self.pos)
    }
}
// fatfs requires Write even for read-only traversal. Never pass a writable handle.
impl Write for View {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::ErrorKind::PermissionDenied.into())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl ext4_view::Ext4Read for View {
    fn read(
        &mut self,
        offset: u64,
        dst: &mut [u8],
    ) -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.seek(SeekFrom::Start(offset))?;
        self.read_exact(dst)?;
        Ok(())
    }
}

//! Read-only Hyper-V adapters. Resolve parents before constructing a reader,
//! checking both the parent identity and the guest disk geometry at every link.
use super::{
    source::{Container, Inputs},
    Result,
};
use atlas_fs_core::io::{block::BlockSource, file::FileSource};
use atlas_vhd::vhd::VhdSource;
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
    sync::Arc,
};
use uuid::Uuid;
use vhdx::{header, metadata, region, Backing, VhdxReader};

const MAX_CHAIN: usize = 64;
struct Cursor(Arc<dyn BlockSource>, u64);
impl Read for Cursor {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        let n = b.len().min(self.0.len().saturating_sub(self.1) as usize);
        if n != 0 {
            self.0
                .read_at(self.1, &mut b[..n])
                .map_err(io::Error::other)?;
        }
        self.1 += n as u64;
        Ok(n)
    }
}
impl Seek for Cursor {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.1 = match to {
            SeekFrom::Start(p) => Some(p),
            SeekFrom::End(n) => self.0.len().checked_add_signed(n),
            SeekFrom::Current(n) => self.1.checked_add_signed(n),
        }
        .ok_or_else(|| io::Error::other("Invalid VHD offset"))?;
        Ok(self.1)
    }
}
fn wide(b: &[u8], big: bool) -> Result<String> {
    if b.len() % 2 != 0 {
        return Err("Invalid Hyper-V parent name.".into());
    }
    let units = b
        .chunks_exact(2)
        .map(|x| {
            if big {
                u16::from_be_bytes([x[0], x[1]])
            } else {
                u16::from_le_bytes([x[0], x[1]])
            }
        })
        .take_while(|v| *v != 0)
        .collect::<Vec<_>>();
    Ok(String::from_utf16(&units)?)
}
fn be64(b: &[u8], i: usize) -> u64 {
    u64::from_be_bytes(b[i..i + 8].try_into().unwrap())
}
fn be32(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes(b[i..i + 4].try_into().unwrap())
}
fn le32(b: &[u8], i: usize) -> usize {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap()) as usize
}
fn le16(b: &[u8], i: usize) -> usize {
    u16::from_le_bytes(b[i..i + 2].try_into().unwrap()) as usize
}

fn footer_valid(b: &[u8]) -> bool {
    b.starts_with(b"conectix")
        && !b
            .iter()
            .enumerate()
            .filter(|(i, _)| !(64..68).contains(i))
            .map(|(_, v)| u32::from(*v))
            .sum::<u32>()
            == be32(b, 64)
}
fn legacy_layer(
    set: &mut Inputs,
    path: &Path,
    depth: usize,
    expected: Option<([u8; 16], u64)>,
) -> Result<(Arc<dyn BlockSource>, u32)> {
    if depth >= MAX_CHAIN {
        return Err("VHD parent chain exceeds 64 disks.".into());
    }
    let file = Arc::new(FileSource::open(path)?);
    let mut footer = [0; 512];
    file.read_at(
        file.len().checked_sub(512).ok_or("Truncated VHD")?,
        &mut footer,
    )?;
    if !footer_valid(&footer) {
        file.read_at(0, &mut footer)?;
    }
    if !footer_valid(&footer) {
        return Err("Cannot validate either VHD footer.".into());
    }
    let size = be64(&footer, 48);
    let kind = be32(&footer, 60);
    if let Some((id, len)) = expected {
        if id == [0; 16] || footer[68..84] != id || size != len {
            return Err("The VHD parent disk ID or size does not match its child.".into());
        }
    }
    let parent = if kind == 4 {
        let mut h = [0; 1024];
        file.read_at(be64(&footer, 16), &mut h)?;
        if !h.starts_with(b"cxsparse") {
            return Err("Missing VHD dynamic header.".into());
        }
        let mut name = wide(&h[64..576], true)?;
        for loc in h[576..768].chunks_exact(24) {
            if &loc[..4] != b"W2ru" {
                continue;
            }
            let n = be32(loc, 8) as usize;
            if !(2..=65536).contains(&n) {
                continue;
            }
            let mut b = vec![0; n];
            file.read_at(be64(loc, 16), &mut b)?;
            name = wide(&b, false)?;
            break;
        }
        let p = set.parent_disk(path, &name, &["vhd", "avhd"], "VHD parent disk")?;
        Some(legacy_layer(set, &p, depth + 1, Some((h[40..56].try_into()?, size)))?.0)
    } else {
        None
    };
    Ok((Arc::new(VhdSource::new(file, parent)?), kind))
}
pub(super) fn legacy(set: &mut Inputs, path: &Path) -> Result<Container> {
    let (view, kind) = legacy_layer(set, path, 0, None)?;
    let size = view.len();
    let format = match kind {
        2 => "VHD · fixed",
        3 => "VHD · dynamic",
        _ => "VHD · differencing",
    }
    .into();
    Ok(Container {
        reader: Box::new(Cursor(view, 0)),
        size,
        format,
        sector_size: 512,
    })
}

fn locator(meta: &[u8]) -> Result<(String, Uuid)> {
    let count = le16(meta, 10);
    let entries = meta
        .get(32..32 + count * 32)
        .ok_or("Truncated VHDX metadata table")?;
    let entry = entries
        .chunks_exact(32)
        .find(|e| e[..16] == metadata::GUID_PARENT_LOCATOR)
        .ok_or("The VHDX needs a parent disk but has no parent locator.")?;
    let start = le32(entry, 16);
    let b = meta
        .get(start..start + le32(entry, 20))
        .filter(|b| b.len() >= 20)
        .ok_or("Truncated VHDX parent locator")?;
    if Uuid::from_bytes_le(b[..16].try_into()?)
        != Uuid::from_u128(0xb04aefb7_d19e_4a81_b789_25b8e9445913)
    {
        return Err("Unsupported VHDX parent locator type.".into());
    }
    let mut parent = None;
    let mut original_path = None;
    let mut id = None;
    for rec in b
        .get(20..20 + le16(b, 18) * 12)
        .ok_or("Invalid VHDX parent locator table")?
        .chunks_exact(12)
    {
        let field = |offset: usize, size: usize| -> Result<String> {
            let start = le32(rec, offset);
            wide(
                b.get(start..start + le16(rec, size))
                    .ok_or("Invalid VHDX parent field")?,
                false,
            )
        };
        match field(0, 8)?.as_str() {
            "relative_path" if parent.is_none() => parent = Some(field(4, 10)?),
            "absolute_win32_path" | "volume_path" if original_path.is_none() => {
                original_path = Some(field(4, 10)?)
            }
            "parent_linkage" if id.is_none() => id = Some(Uuid::parse_str(&field(4, 10)?)?),
            "relative_path" | "parent_linkage" => {
                return Err("Conflicting VHDX parent locators.".into())
            }
            _ => {}
        }
    }
    Ok((
        parent
            .or(original_path)
            .ok_or("Missing VHDX parent filename.")?,
        id.ok_or("Missing VHDX parent ID.")?,
    ))
}
fn modern_layer(
    set: &mut Inputs,
    path: &Path,
    depth: usize,
    expected: Option<(Uuid, u64, u32)>,
) -> Result<(VhdxReader, bool)> {
    if depth >= MAX_CHAIN {
        return Err("VHDX parent chain exceeds 64 disks.".into());
    }
    let backing = Backing::File(File::open(path)?);
    let head = backing.read_exact_at(0, 1024 * 1024)?;
    if !head.starts_with(vhdx::FILE_MAGIC) {
        return Err("Invalid VHDX signature.".into());
    }
    let active = header::parse_active_header(&head)?;
    let table =
        region::parse_region_table(&head, header::REGION_TABLE1_OFFSET as usize, backing.len())
            .or_else(|_| {
                region::parse_region_table(
                    &head,
                    header::REGION_TABLE2_OFFSET as usize,
                    backing.len(),
                )
            })?;
    let region = table.metadata;
    if !(65536..=16 * 1024 * 1024).contains(&region.length) || table.bat.length > 768 * 1024 * 1024
    {
        return Err("Invalid VHDX metadata or allocation table size.".into());
    }
    let bytes = backing.read_exact_at(region.file_offset, region.length as usize)?;
    let meta = metadata::parse_metadata(&bytes, 0, region.length)?;
    meta.validate()?;
    if let Some((id, size, sector)) = expected {
        let valid = [header::HEADER1_OFFSET, header::HEADER2_OFFSET]
            .into_iter()
            .find_map(|pos| {
                let h = &head[pos as usize..pos as usize + 4096];
                let mut tmp = h.to_vec();
                tmp[4..8].fill(0);
                (h.starts_with(b"head")
                    && le32(h, 4) == header::crc32c(&tmp) as usize
                    && h[8..16] == active.sequence_number.to_le_bytes())
                .then(|| Uuid::from_bytes_le(h[32..48].try_into().unwrap()))
            });
        if id.is_nil()
            || valid != Some(id)
            || size != meta.virtual_disk_size
            || sector != meta.logical_sector_size
        {
            return Err(
                "The VHDX parent disk ID, size or sector size does not match its child.".into(),
            );
        }
    }
    let parent = if meta.has_parent {
        let (name, id) = locator(&bytes)?;
        let p = set.parent_disk(path, &name, &["vhdx", "avhdx"], "VHDX parent disk")?;
        let (parent, _) = modern_layer(
            set,
            &p,
            depth + 1,
            Some((id, meta.virtual_disk_size, meta.logical_sector_size)),
        )?;
        Some(Box::new(parent))
    } else {
        None
    };
    let reader = VhdxReader::from_backing(backing, parent)?;
    Ok((reader, meta.has_parent))
}
pub(super) fn modern(set: &mut Inputs, path: &Path) -> Result<Container> {
    let (reader, child) = modern_layer(set, path, 0, None)?;
    Ok(Container {
        size: reader.virtual_disk_size(),
        sector_size: reader.logical_sector_size().into(),
        format: if child {
            "VHDX · differencing"
        } else {
            "VHDX"
        }
        .into(),
        reader: Box::new(reader),
    })
}

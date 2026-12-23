//! Compose verified VMware layers from read-only streams. Only a genuinely
//! absent grain falls through to the parent. Explicit zeros mask older data.
use super::{
    source::{Container, Inputs},
    Result,
};
use std::{
    fs::File,
    io::{self, BufReader, Read, Seek, SeekFrom},
    path::Path,
};
use vmdk::VmdkReader;

const SECTOR: u64 = 512;
const MAX_SIZE: u64 = 64 << 40;
struct Chain {
    layers: Vec<Vec<Extent>>,
    size: u64,
    pos: u64,
}
struct Extent {
    start: u64,
    end: u64,
    data: Data,
}
enum Data {
    Zero,
    Flat(File, u64),
    Sparse(Box<Sparse>),
}
struct Sparse {
    disk: VmdkReader<BufReader<File>>,
    grain: u64,
    map: Option<Map>,
}
struct Map {
    source: BufReader<File>,
    directory: u64,
    entries: u64,
    se_tables: Option<u64>,
}
fn le32(b: &[u8], i: usize) -> u64 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap()).into()
}
fn le64(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}
fn sectors(n: u64) -> Result<u64> {
    n.checked_mul(SECTOR)
        .filter(|v| *v <= MAX_SIZE)
        .ok_or_else(|| "Invalid VMDK extent size or offset.".into())
}
fn address(base: u64, offset: u64) -> io::Result<u64> {
    base.checked_mul(SECTOR)
        .and_then(|b| b.checked_add(offset))
        .ok_or_else(|| io::Error::other("Invalid VMware grain address"))
}
impl Map {
    fn load(path: &Path) -> Result<Self> {
        let mut source = BufReader::new(File::open(path)?);
        let mut h = [0; 512];
        source.read_exact(&mut h)?;
        let (directory, entries, se_tables) = if h.starts_with(b"KDMV") {
            if le64(&h, 56) == u64::MAX {
                source.seek(SeekFrom::End(-1024))?;
                source.read_exact(&mut h)?;
            }
            (le64(&h, 56), le32(&h, 44), None)
        } else if h.starts_with(b"COWD") {
            (4, 4096, None)
        } else if le64(&h, 0) == 0xcafebabe {
            (le64(&h, 128), 4096, Some(le64(&h, 144)))
        } else {
            return Err("Unknown VMware snapshot extent.".into());
        };
        if entries == 0 || directory == 0 {
            return Err("Missing VMware grain directory.".into());
        }
        Ok(Self {
            source,
            directory,
            entries,
            se_tables,
        })
    }
    fn entry(&mut self, sector: u64, n: u64, width: u64) -> io::Result<u64> {
        self.source
            .seek(SeekFrom::Start(address(sector, n * width)?))?;
        let mut b = [0; 8];
        self.source.read_exact(&mut b[..width as usize])?;
        Ok(u64::from_le_bytes(b))
    }
    // vmdk-core's is_allocated groups explicit zeros with absent grains.
    // Consult the allocation map separately only for the non-base layers.
    fn owns(&mut self, index: u64) -> io::Result<bool> {
        let width = if self.se_tables.is_some() { 8 } else { 4 };
        let dir = self.entry(self.directory, index / self.entries, width)?;
        if dir == 0 {
            return Ok(false);
        }
        let table = if let Some(base) = self.se_tables {
            if dir >> 32 != 0x10000000 {
                return Err(io::Error::other("Invalid seSparse directory entry"));
            }
            base.checked_add((dir & 0xffffffff) * 64)
                .ok_or_else(|| io::Error::other("Invalid seSparse table"))?
        } else {
            dir
        };
        Ok(self.entry(table, index % self.entries, width)? != 0)
    }
}
impl Read for Chain {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.size || b.is_empty() {
            return Ok(0);
        }
        let mut n = b.len();
        for layer in &mut self.layers {
            let i = layer.partition_point(|e| e.end <= self.pos);
            let ext = layer
                .get_mut(i)
                .ok_or_else(|| io::Error::other("Missing VMware extent"))?;
            let pos = self.pos - ext.start;
            n = n.min((ext.end - self.pos) as usize);
            match &mut ext.data {
                Data::Zero => b[..n].fill(0),
                Data::Flat(file, offset) => {
                    file.seek(SeekFrom::Start(*offset + pos))?;
                    file.read_exact(&mut b[..n])?;
                }
                Data::Sparse(s) => {
                    if let Some(map) = &mut s.map {
                        n = n.min((s.grain - pos % s.grain) as usize);
                        if !map.owns(pos / s.grain)? {
                            continue;
                        }
                    }
                    s.disk.seek(SeekFrom::Start(pos))?;
                    s.disk.read_exact(&mut b[..n])?;
                }
            }
            self.pos += n as u64;
            return Ok(n);
        }
        Err(io::Error::other("No base layer for this VMware block"))
    }
}
impl Seek for Chain {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.pos = match to {
            SeekFrom::Start(p) => Some(p),
            SeekFrom::End(n) => self.size.checked_add_signed(n),
            SeekFrom::Current(n) => self.pos.checked_add_signed(n),
        }
        .ok_or_else(|| io::Error::other("Invalid VMware disk offset"))?;
        Ok(self.pos)
    }
}
fn field<'a>(text: &'a str, key: &str) -> Result<Option<&'a str>> {
    let mut found = None;
    for (k, value) in text.lines().filter_map(|line| line.split_once('=')) {
        if k.trim().eq_ignore_ascii_case(key) {
            if found.is_some() {
                return Err(format!("Duplicate VMDK {key}.").into());
            }
            found = Some(value.trim().trim_matches('"'));
        }
    }
    Ok(found)
}
fn cid(text: &str, key: &str) -> Result<Option<u32>> {
    field(text, key)?
        .map(|s| u32::from_str_radix(s, 16).map_err(Into::into))
        .transpose()
}
fn sparse(path: &Path) -> Result<VmdkReader<BufReader<File>>> {
    let mut file = BufReader::new(File::open(path)?);
    let mut h = [0; 512];
    file.read_exact(&mut h)?;
    if le64(&h, 0) == 0xcafebabe {
        sectors(le64(&h, 16))?;
    }
    if h.starts_with(b"COWD") && le32(&h, 20) != 4 {
        return Err("Unsupported COWD directory location.".into());
    }
    file.rewind()?;
    Ok(VmdkReader::open(file).map_err(|e| format!("Cannot read VMDK {}. {e}", path.display()))?)
}
fn sparse_data(
    path: &Path,
    disk: VmdkReader<BufReader<File>>,
    child: bool,
    len: u64,
) -> Result<Data> {
    let grain = disk.info().grain_size_bytes;
    if disk.virtual_disk_size() != len || grain == 0 {
        return Err("VMDK extent size disagrees with its descriptor.".into());
    }
    let map = child.then(|| Map::load(path)).transpose()?;
    Ok(Data::Sparse(Box::new(Sparse { disk, grain, map })))
}
fn token<'a>(line: &mut &'a str) -> Result<&'a str> {
    let input = line.trim_start();
    if let Some(rest) = input.strip_prefix('"') {
        let (word, after) = rest.split_once('"').ok_or("Unclosed VMDK filename")?;
        *line = after;
        Ok(word)
    } else {
        let n = input.find(char::is_whitespace).unwrap_or(input.len());
        if n == 0 {
            return Err("Incomplete VMDK extent entry.".into());
        }
        *line = &input[n..];
        Ok(&input[..n])
    }
}
fn extents(
    set: &mut Inputs,
    path: &Path,
    text: &str,
    mut embedded: Option<VmdkReader<BufReader<File>>>,
    child: bool,
) -> Result<Vec<Extent>> {
    let one = embedded.is_some();
    let mut start = 0u64;
    let mut list = Vec::new();
    for line in text.lines() {
        let mut line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let access = token(&mut line)?;
        if !matches!(access, "RW" | "RDONLY" | "NOACCESS") {
            if access.contains('=') || line.trim_start().starts_with('=') {
                continue;
            }
            return Err("Unrecognized VMDK descriptor entry.".into());
        }
        if access == "NOACCESS" {
            return Err("The VMDK references an inaccessible extent.".into());
        }
        let length = sectors(token(&mut line)?.parse()?)?;
        let end = start
            .checked_add(length)
            .filter(|v| *v <= MAX_SIZE && *v > start)
            .ok_or("Invalid VMware extent boundaries")?;
        let kind = token(&mut line)?;
        let data = if one {
            if kind != "SPARSE" {
                return Err("Invalid embedded VMware extent type.".into());
            }
            sparse_data(
                path,
                embedded
                    .take()
                    .ok_or("Unexpected extra embedded VMware extent")?,
                child,
                length,
            )?
        } else if kind == "ZERO" {
            Data::Zero
        } else {
            let name = token(&mut line)?;
            let part = set.companion(
                path,
                name,
                &["vmdk", "img", "raw", "dd", "bin"],
                "VMDK extent",
            )?;
            match kind {
                "FLAT" | "VMFS" => {
                    let offset = if line.trim().is_empty() {
                        0
                    } else {
                        sectors(token(&mut line)?.parse()?)?
                    };
                    let file = File::open(part)?;
                    if file.metadata()?.len() < offset + length {
                        return Err(format!("Truncated VMware extent {name}.").into());
                    }
                    Data::Flat(file, offset)
                }
                "SPARSE" | "VMFSSPARSE" | "SESPARSE" => {
                    sparse_data(&part, sparse(&part)?, child, length)?
                }
                _ => return Err(format!("Unsupported VMware extent type {kind}.").into()),
            }
        };
        list.push(Extent { data, start, end });
        start = end;
    }
    if list.is_empty() {
        return Err(
            "Select the VMware descriptor or complete disk, rather than an individual extent."
                .into(),
        );
    }
    Ok(list)
}
pub(super) fn open(set: &mut Inputs, path: &Path) -> Result<Container> {
    let mut current = path.to_owned();
    let mut expected = None;
    let mut chain = Chain {
        layers: vec![],
        size: 0,
        pos: 0,
    };
    let mut format = String::new();
    loop {
        if chain.layers.len() >= 64 {
            return Err("VMDK chain exceeds 64 disks.".into());
        }
        let mut f = File::open(&current)?;
        let mut h = [0; 4];
        f.read_exact(&mut h)?;
        let (descriptor, embedded) = if &h == b"KDMV" {
            let disk = sparse(&current)?;
            (disk.descriptor_text().to_owned(), Some(disk))
        } else {
            if f.metadata()?.len() > 1024 * 1024 || !matches!(h[0], b'#' | 0xef) {
                return Err(
                    "Select the VMware descriptor, not a flat extent or delta file.".into(),
                );
            }
            f.rewind()?;
            let mut text = String::new();
            f.read_to_string(&mut text)?;
            (text.trim_start_matches('\u{feff}').to_owned(), None)
        };
        let text = descriptor.split('\0').next().unwrap_or("");
        if expected.is_some() && cid(text, "CID")? != expected {
            return Err(format!(
                "The VMDK parent disk ID does not match the snapshot. Check {}.",
                current.display()
            )
            .into());
        }
        let parent = cid(text, "parentCID")?.filter(|v| *v != u32::MAX);
        let hint = field(text, "parentFileNameHint")?;
        if parent.is_some() != hint.is_some() {
            return Err(
                "This VMDK needs a parent disk name and matching parentCID in its descriptor."
                    .into(),
            );
        }
        let layer = extents(set, &current, text, embedded, parent.is_some())?;
        let size = layer.last().unwrap().end;
        if chain.layers.is_empty() {
            let kind = field(text, "createType")?.unwrap_or("descriptor");
            if kind.len() > 64 || !kind.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return Err("Invalid VMware disk type.".into());
            }
            format = format!("VMDK · {kind}");
            chain.size = size;
        } else if size != chain.size {
            return Err("The VMDK parent disk size does not match its child.".into());
        }
        chain.layers.push(layer);
        let Some(name) = hint else { break };
        expected = parent;
        current = set.parent_disk(&current, name, &["vmdk"], "VMDK parent disk")?;
    }
    if chain.layers.len() > 1 {
        format.push_str(&format!(" · {} layers", chain.layers.len()))
    }
    Ok(Container {
        size: chain.size,
        reader: Box::new(BufReader::with_capacity(65536, chain)),
        format,
        sector_size: 512,
    })
}

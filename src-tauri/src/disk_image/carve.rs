//! Recognize bounded, contiguous objects without opening, rendering or
//! decompressing their contents. Reset at every gap in the allocation map.
use super::Result;
use aho_corasick::AhoCorasick;
use memchr::memmem;
use std::sync::LazyLock;

const LIMIT: usize = 32 * 1024 * 1024;
const HEADERS: [&[u8]; 9] = [
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",
    b"%PDF-",
    b"PK\x03\x04",
    b"SQLite format 3\0",
    b"GIF87a",
    b"GIF89a",
    b"RIFF",
    b"BM",
];
static SEARCH: LazyLock<AhoCorasick> = LazyLock::new(|| AhoCorasick::new(HEADERS).unwrap());

#[derive(Default)]
pub(super) struct Carver {
    tail: Vec<u8>,
    emitted_until: u64,
}
impl Carver {
    pub fn feed(
        &mut self,
        offset: u64,
        data: &[u8],
        mut save: impl FnMut(u64, &str, &[u8]) -> Result<()>,
    ) -> Result<()> {
        let base = offset - self.tail.len() as u64;
        self.tail.extend_from_slice(data);
        let mut keep = self.tail.len().saturating_sub(15);
        // Avoid rescanning megabytes for each local ZIP header or PDF prefix.
        let mut pdf_end = 0;
        let mut zip_end = 0;
        let mut cursor = self.emitted_until.saturating_sub(base) as usize;
        while cursor < self.tail.len() {
            let Some(hit) = SEARCH.find(&self.tail[cursor..]) else {
                break;
            };
            let i = cursor + hit.start();
            let input = &self.tail[i..(i + LIMIT).min(self.tail.len())];
            let (ext, outcome) = match hit.pattern().as_usize() {
                0 => ("png", png(input)),
                1 => ("jpg", jpeg(input)),
                2 => (
                    "pdf",
                    pdf(input, marker(&self.tail, i, b"%%EOF", &mut pdf_end)),
                ),
                3 => (
                    "zip",
                    zip(input, marker(&self.tail, i, b"PK\x05\x06", &mut zip_end)),
                ),
                4 => ("sqlite", sqlite(input)),
                5 | 6 => ("gif", gif(input)),
                7 => riff(input),
                _ => ("bmp", bmp(input)),
            };
            // None means a potential object needs another chunk, Some(0)
            // rejects the candidate. Never join two disjoint extents.
            if let Some(n) = outcome.filter(|n| *n > 0 && *n <= input.len()) {
                save(base + i as u64, ext, &input[..n])?;
                cursor = i + n;
                self.emitted_until = base + cursor as u64;
            } else {
                if input.len() < LIMIT && outcome != Some(0) {
                    keep = keep.min(i);
                }
                cursor = i + 1;
            }
        }
        self.tail.drain(..keep);
        Ok(())
    }
}
fn le(b: &[u8], pos: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(pos..pos + 4)?.try_into().ok()?) as usize)
}
fn word(b: &[u8], pos: usize) -> Option<usize> {
    Some(u16::from_le_bytes(b.get(pos..pos + 2)?.try_into().ok()?) as usize)
}
fn bmp(b: &[u8]) -> Option<usize> {
    let len = le(b, 2)?;
    if !(54..=LIMIT).contains(&len)
        || le(b, 6)? != 0
        || !matches!(le(b, 14)?, 40 | 52 | 56 | 108 | 124)
        || le(b, 10)? < 14 + le(b, 14)?
        || le(b, 10)? >= len
        || word(b, 26)? != 1
        || !matches!(word(b, 28)?, 1 | 4 | 8 | 16 | 24 | 32)
        || le(b, 18)? == 0
        || le(b, 22)? == 0
    {
        return Some(0);
    }
    Some(len)
}
fn riff(b: &[u8]) -> (&'static str, Option<usize>) {
    let Some(tag) = b.get(8..16) else {
        return ("", None);
    };
    let ext = match tag {
        b"WAVEfmt " => "wav",
        b"WEBPVP8 " | b"WEBPVP8X" | b"WEBPVP8L" => "webp",
        b"AVI LIST" => "avi",
        _ => return ("", Some(0)),
    };
    let n = le(b, 4).unwrap() + 8;
    if !(24..=LIMIT).contains(&n) {
        return (ext, Some(0));
    }
    let Some(bytes) = b.get(..n) else {
        return (ext, None);
    };
    let mut pos = 12;
    let mut body = false;
    while pos + 8 <= n {
        let size = le(bytes, pos + 4).unwrap();
        if size > 0
            && matches!(
                &bytes[pos..pos + 4],
                b"data" | b"VP8 " | b"VP8L" | b"ANMF" | b"LIST"
            )
        {
            body = true;
        }
        pos += 8 + size + (size & 1);
    }
    (ext, Some(if body && pos == n { n } else { 0 }))
}
fn gif(b: &[u8]) -> Option<usize> {
    if word(b, 6)? == 0 || word(b, 8)? == 0 {
        return Some(0);
    }
    let colors = |flags: u8| {
        if flags & 128 != 0 {
            6usize << (flags & 7)
        } else {
            0
        }
    };
    let mut p = 13 + colors(*b.get(10)?);
    let mut image = false;
    loop {
        match b.get(p)? {
            0x3b => return Some(if image { p + 1 } else { 0 }),
            0x21 => p += 2,
            0x2c => {
                if word(b, p + 5)? == 0 || word(b, p + 7)? == 0 {
                    return Some(0);
                }
                p += 10 + colors(*b.get(p + 9)?);
                if !(2..=8).contains(b.get(p)?) {
                    return Some(0);
                }
                p += 1;
                image = true;
            }
            _ => return Some(0),
        }
        loop {
            let len = *b.get(p)? as usize;
            p += len + 1;
            if len == 0 {
                break;
            }
        }
    }
}
pub(super) fn picture(bytes: &[u8]) -> Option<&'static str> {
    let (typ, w, h) = if bytes.starts_with(HEADERS[0]) && png(bytes)? == bytes.len() {
        ("image/png", be(bytes, 16)?, be(bytes, 20)?)
    } else if bytes.starts_with(HEADERS[1]) && jpeg(bytes)? == bytes.len() {
        let mut p = 2;
        loop {
            if *bytes.get(p)? != 255 {
                return None;
            }
            p += 1;
            while *bytes.get(p)? == 255 {
                p += 1;
            }
            let tag = *bytes.get(p)?;
            p += 1;
            if matches!(tag, 0xc0 | 0xc1 | 0xc2) {
                let dim = |i| u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
                bytes.get(p..p + 7)?;
                break ("image/jpeg", dim(p + 5), dim(p + 3));
            }
            if tag == 0xda {
                return None;
            }
            let len = u16::from_be_bytes(bytes.get(p..p + 2)?.try_into().ok()?) as usize;
            if len < 2 {
                return None;
            }
            p += len;
        }
    } else if bytes.starts_with(b"BM") && bmp(bytes)? == bytes.len() {
        ("image/bmp", le(bytes, 18)?, le(bytes, 22)?)
    } else {
        return None;
    };
    (w > 0 && h > 0 && w.checked_mul(h)? <= 16_000_000).then_some(typ)
}

fn be(b: &[u8], i: usize) -> Option<usize> {
    Some(u32::from_be_bytes(b.get(i..i + 4)?.try_into().ok()?) as usize)
}
fn png(b: &[u8]) -> Option<usize> {
    let mut i = 8;
    let mut data = false;
    loop {
        let size = be(b, i)?;
        if size > LIMIT {
            return Some(0);
        }
        let kind = b.get(i + 4..i + 8)?;
        if i == 8 && (size != 13 || kind != b"IHDR" || be(b, 16)? == 0 || be(b, 20)? == 0) {
            return Some(0);
        }
        let end = i + 8 + size;
        if be(b, end)? != crc32fast::hash(&b[i + 4..end]) as usize {
            return Some(0);
        }
        if kind == b"IDAT" {
            data = true;
        }
        if kind == b"IEND" {
            return Some(if size == 0 && data { end + 4 } else { 0 });
        }
        i = end + 4;
    }
}
fn jpeg(b: &[u8]) -> Option<usize> {
    let (mut i, mut frame, mut scan) = (2, false, false);
    loop {
        if *b.get(i)? != 0xff {
            return Some(0);
        }
        i += 1;
        while *b.get(i)? == 0xff {
            i += 1;
        }
        let marker = b[i];
        i += 1;
        match marker {
            0xd9 => return Some(if frame && scan { i } else { 0 }),
            0xc0..=0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf => frame = true,
            0xda => scan = true,
            0 | 0xd8 => return Some(0),
            _ => {}
        }
        let size = u16::from_be_bytes(b.get(i..i + 2)?.try_into().ok()?) as usize;
        if size < 2 {
            return Some(0);
        }
        i += size;
        if marker == 0xda {
            loop {
                i += memchr::memchr(0xff, b.get(i..)?)?;
                if !matches!(*b.get(i + 1)?, 0 | 0xd0..=0xd7) {
                    break;
                }
                i += 2;
            }
        }
    }
}
fn marker(data: &[u8], start: usize, needle: &[u8], cached: &mut usize) -> Option<usize> {
    if *cached <= start {
        *cached = memmem::find(&data[start..], needle).map_or(data.len(), |i| i + start);
    }
    (*cached < data.len() && *cached - start + needle.len() <= LIMIT).then_some(*cached - start)
}
fn pdf(b: &[u8], end: Option<usize>) -> Option<usize> {
    if !matches!(*b.get(5)?, b'1' | b'2') || *b.get(6)? != b'.' || !b.get(7)?.is_ascii_digit() {
        return Some(0);
    }
    let end = end?;
    let Some(pos) = memmem::rfind(&b[..end], b"startxref") else {
        return Some(0);
    };
    let offset = std::str::from_utf8(&b[pos + 9..end])
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok());
    Some(if offset.is_some_and(|v| v > 0 && v < pos) {
        end + 5
    } else {
        0
    })
}
fn zip(b: &[u8], pos: Option<usize>) -> Option<usize> {
    let pos = pos?;
    let end = b.get(pos..pos + 22)?;
    let len = u32::from_le_bytes(end[12..16].try_into().ok()?) as usize;
    let index = u32::from_le_bytes(end[16..20].try_into().ok()?) as usize;
    if index.checked_add(len) != Some(pos)
        || !b.get(index..).is_some_and(|s| s.starts_with(b"PK\x01\x02"))
    {
        return Some(0);
    }
    Some(pos + 22 + u16::from_le_bytes([end[20], end[21]]) as usize)
}
fn sqlite(b: &[u8]) -> Option<usize> {
    let page = u16::from_be_bytes(b.get(16..18)?.try_into().ok()?) as usize;
    let page = if page == 1 { 65536 } else { page };
    if page < 512
        || !page.is_power_of_two()
        || b.get(21..24)? != [64, 32, 32]
        || !matches!(*b.get(100)?, 5 | 13)
    {
        return Some(0);
    }
    Some(page.checked_mul(be(b, 28)?)?.min(LIMIT + 1))
}

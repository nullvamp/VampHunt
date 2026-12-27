// Link zlib for the native reader's compressed Mac file forks.
extern crate libz_sys;
use std::ffi::{c_char, c_void};
pub type ReadAt = unsafe extern "C" fn(*mut c_void, i64, *mut u8, usize) -> i64;
pub type Record = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const c_char,
    u64,
    i64,
    *const c_void,
    i64,
    *const c_char,
) -> i32;
pub type Extent = unsafe extern "C" fn(*mut c_void, u64, u64) -> i32;
extern "C" {
    pub fn vh_runs(
        attr: *const c_void,
        ctx: *mut c_void,
        run: unsafe extern "C" fn(*mut c_void, u64, u64, u64),
    ) -> i32;
    pub fn vh_attr_read(attr: *const c_void, offset: i64, buf: *mut u8, len: usize) -> i64;
    pub fn vh_recover(
        reader: *mut c_void,
        size: i64,
        kind: i32,
        block: u64,
        read: ReadAt,
        sink: *mut c_void,
        record: Option<Record>,
        extent: Option<Extent>,
    ) -> i32;
}

#[repr(C)]
#[derive(Default)]
pub struct BrowserInfo {
    pub record: u64,
    pub size: i64,
    pub modified: i64,
    pub created: i64,
    pub accessed: i64,
    pub modified_ns: u32,
    pub created_ns: u32,
    pub accessed_ns: u32,
    pub kind: i32,
}

pub type Item = unsafe extern "C" fn(*mut c_void, usize, *const c_char, i32, i32) -> i32;

extern "C" {
    pub fn vh_apfs_volumes(
        reader: *mut c_void,
        size: i64,
        read: ReadAt,
        ctx: *mut c_void,
        volume: unsafe extern "C" fn(*mut c_void, u64, *const c_char, i32),
    ) -> i32;
    pub fn vh_ntfs_data(
        browser: *mut c_void,
        record: u64,
        seq: u16,
        name: *const c_char,
        length: i64,
        attr: *mut *const c_void,
    ) -> *mut c_void;
    pub fn vh_release_file(file: *mut c_void);
    pub fn vh_streams(
        browser: *mut c_void,
        index: usize,
        ctx: *mut c_void,
        stream: unsafe extern "C" fn(*mut c_void, u16, *const c_char, i64) -> i32,
    ) -> i32;
    pub fn vh_browser_open(
        reader: *mut c_void,
        size: i64,
        kind: i32,
        block: u64,
        read: ReadAt,
    ) -> *mut c_void;
    pub fn vh_browser_close(browser: *mut c_void);
    pub fn vh_browser_list(
        browser: *mut c_void,
        path: *const usize,
        depth: usize,
        ctx: *mut c_void,
        item: Item,
    ) -> i32;
    pub fn vh_browser_link(browser: *mut c_void, index: usize, out: *mut u8, capacity: usize) -> usize;
    pub fn vh_browser_info(browser: *mut c_void, index: usize, out: *mut BrowserInfo) -> i32;
    pub fn vh_browser_read(
        browser: *mut c_void,
        index: usize,
        stream: i32,
        offset: i64,
        buf: *mut u8,
        len: usize,
        sink: *mut c_void,
        consume: Option<unsafe extern "C" fn(*mut c_void, *const c_void, i64) -> i32>,
    ) -> *const c_char;
}

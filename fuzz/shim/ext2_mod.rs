//! Stand-in for src/ext2/mod.rs: an in-memory filesystem image with just what
//! extents.rs, journal.rs and inline.rs use. The helpers marked "kernel" are copies of
//! the real ones in src/ext2/mod.rs; keep them in step.
#![allow(dead_code, unused_imports)]
use crate::syscall::errno::*;
pub use alloc::boxed::Box;
pub use alloc::collections::BTreeMap;
pub use alloc::string::String;
pub use alloc::sync::Arc;
pub use alloc::vec::Vec;

pub mod crc32c;
pub mod extents;
pub mod inline;
pub mod journal;

pub type Result<T> = core::result::Result<T, i64>;

// kernel
pub fn rd16(b: &[u8], o: usize) -> u16 { u16::from_le_bytes([b[o], b[o + 1]]) }
pub fn rd32(b: &[u8], o: usize) -> u32 { u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) }

pub const S_IFMT: u16 = 0o170000;
pub const S_IFDIR: u16 = 0o040000;
pub const S_IFREG: u16 = 0o100000;
pub const EXTENTS_FL: u32 = 0x0008_0000;
pub const INLINE_DATA_FL: u32 = 0x1000_0000;

#[derive(Clone)]
pub struct RawInode(pub Vec<u8>);

impl RawInode {
    // kernel
    pub fn mode(&self) -> u16 { rd16(&self.0, 0) }
    pub fn is_dir(&self) -> bool { self.mode() & S_IFMT == S_IFDIR }
    pub fn is_reg(&self) -> bool { self.mode() & S_IFMT == S_IFREG }
    pub fn size(&self) -> u64 {
        let lo = rd32(&self.0, 4) as u64;
        if self.is_reg() || self.is_dir() { lo | (rd32(&self.0, 108) as u64) << 32 } else { lo }
    }
    pub fn flags(&self) -> u32 { rd32(&self.0, 32) }
    pub fn uses_extents(&self) -> bool { self.flags() & EXTENTS_FL != 0 }
    pub fn inline_data(&self) -> bool { self.flags() & INLINE_DATA_FL != 0 }
}

pub type Overlay = BTreeMap<u64, Box<[u8]>>;

pub struct Geometry { pub bs: usize, pub blocks_count: u64, pub filetype: bool }

pub struct Ext2Fs {
    pub g: Geometry,
    /// The disk: block n is image[n * bs..]; reads past its end fail (EIO), like a
    /// short device.
    pub image: Vec<u8>,
    pub inodes: BTreeMap<u32, RawInode>,
    pub overlay: Overlay,
}

pub enum Blk<'a> { Mem(&'a [u8]) }
impl Blk<'_> {
    pub fn data(&self) -> &[u8] { match self { Blk::Mem(s) => s } }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Map { pub phys: u64, pub len: u64 }

pub struct E2Node {
    pub fs: Arc<Ext2Fs>,
    pub ino: u32,
    pub raw: spin::Mutex<RawInode>,
    pub ext_cache: spin::Mutex<Option<extents::Cached>>,
}

impl E2Node {
    pub fn new(fs: Arc<Ext2Fs>, ino: u32, raw: RawInode) -> E2Node {
        E2Node { fs, ino, raw: spin::Mutex::new(raw), ext_cache: spin::Mutex::new(None) }
    }
    pub fn raw(&self) -> RawInode { self.raw.lock().clone() }
}

impl Ext2Fs {
    pub fn bs(&self) -> usize { self.g.bs }

    // kernel (bounds check), then the image instead of the buffer cache
    pub fn read_block(&self, b: u64) -> Result<Blk<'_>> {
        if b == 0 || b >= self.g.blocks_count { return Err(EIO); }
        if let Some(d) = self.overlay.get(&b) { return Ok(Blk::Mem(d)); }
        let start = (b as usize).checked_mul(self.g.bs).ok_or(EIO)?;
        self.image.get(start..start + self.g.bs).map(Blk::Mem).ok_or(EIO)
    }

    pub fn load_inode(&self, ino: u32) -> Result<RawInode> { self.inodes.get(&ino).cloned().ok_or(EIO) }

    /// kernel `map`, with the indirect-block path limited to the 12 direct pointers.
    pub fn map(&self, node: &E2Node, idx: u64) -> Result<Map> {
        let (extents, inline) = { let r = node.raw.lock(); (r.uses_extents(), r.inline_data()) };
        if inline { return Err(EIO); }
        if extents { return extents::lookup(self, node, idx); }
        if idx >= 12 { return Err(EFBIG); }
        Ok(Map { phys: rd32(&node.raw.lock().0, 40 + 4 * idx as usize) as u64, len: 1 })
    }

    // kernel
    fn entry_name_len(&self, blk: &[u8], pos: usize) -> usize {
        if self.g.filetype { blk[pos + 6] as usize } else { rd16(blk, pos + 6) as usize }
    }

    // kernel
    pub fn walk_entries(&self, blk: &[u8], base: u64, from: u64, f: &mut impl FnMut(&str, u32, u8, u64, usize) -> bool) -> bool {
        let len = blk.len();
        let mut pos = 0;
        while pos + 8 <= len {
            let ino = rd32(blk, pos);
            let rec = rd16(blk, pos + 4) as usize;
            if rec < 8 || pos + rec > len { break; } // corrupt: stop here
            let nlen = self.entry_name_len(blk, pos);
            let at = base + pos as u64;
            if ino != 0 && at >= from && pos + 8 + nlen <= len {
                let name = core::str::from_utf8(&blk[pos + 8..pos + 8 + nlen]).unwrap_or("?");
                let t = if self.g.filetype { blk[pos + 7] } else { 0 };
                if !f(name, ino, t, at, rec) { return false; }
            }
            pos += rec;
        }
        true
    }
}

//! ext4 inline data (src/ext2/inline.rs, the kernel's code): file contents and
//! directory entries stored in the inode and its in-inode "system.data" xattr.
#![no_main]
extern crate alloc;
#[macro_use]
#[path = "../shim/kernel.rs"]
mod kshim;
#[allow(unused_imports)]
pub use kshim::*;
include!(concat!(env!("OUT_DIR"), "/mod_ext2.rs"));

use crate::ext2::*;
use libfuzzer_sys::arbitrary::{self, Arbitrary};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input { filetype: bool, inode_size_sel: u8, from: u16, raw: Vec<u8> }

fuzz_target!(|inp: Input| {
    let isz = [128usize, 256, 512, 1024][inp.inode_size_sel as usize % 4];
    let mut raw = inp.raw;
    raw.resize(isz, 0);
    let raw = RawInode(raw);
    let fs = Ext2Fs {
        g: Geometry { bs: 4096, blocks_count: 1 << 20, filetype: inp.filetype },
        image: Vec::new(), inodes: BTreeMap::new(), overlay: Overlay::new(),
    };
    if let Ok(d) = inline::data(&fs, &raw) {
        assert_eq!(d.len() as u64, raw.size(), "inline data length differs from i_size");
    }
    let mut seen = 0u32;
    let _ = inline::for_entries(&fs, 12, &raw, inp.from as u64, |name, _ino, _t, pos, rec| {
        assert!(name.len() <= 255);
        assert!(pos >= inp.from as u64 || pos < 2, "entry at {} before from {}", pos, inp.from);
        assert!(rec >= 1);
        seen += 1;
        seen < 10_000
    });
});

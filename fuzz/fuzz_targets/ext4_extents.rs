//! ext4 extent-tree lookups (src/ext2/extents.rs, the kernel's code) on a corrupt
//! filesystem image: an untrusted USB disk. Checks that a mapping never points past the
//! end of the filesystem, and that the per-inode extent cache never changes an answer.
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
struct Input { bs_sel: u8, blocks_count: u32, iblock: [u8; 60], lookups: Vec<u64>, image: Vec<u8> }

fuzz_target!(|inp: Input| {
    let bs = 1024usize << (inp.bs_sel % 3);
    let mut image = inp.image;
    image.truncate(64 * bs);
    let fs = Arc::new(Ext2Fs {
        g: Geometry { bs, blocks_count: inp.blocks_count as u64, filetype: true },
        image, inodes: BTreeMap::new(), overlay: Overlay::new(),
    });
    let mut raw = vec![0u8; 256];
    raw[0..2].copy_from_slice(&0o100644u16.to_le_bytes());
    raw[32..36].copy_from_slice(&EXTENTS_FL.to_le_bytes());
    raw[40..100].copy_from_slice(&inp.iblock);
    let raw = RawInode(raw);
    let cached = E2Node::new(fs.clone(), 12, raw.clone());
    for &idx in inp.lookups.iter().take(32) {
        let idx = if idx & (1 << 63) != 0 { idx } else { idx % 4096 };
        let fresh = E2Node::new(fs.clone(), 12, raw.clone());
        let a = fs.map(&fresh, idx);
        let b = fs.map(&cached, idx);
        assert_eq!(a, b, "extent cache changed the answer for block {}", idx);
        if let Ok(m) = a {
            assert!(m.len >= 1, "empty mapping for block {}", idx);
            if m.phys != 0 {
                let end = m.phys.checked_add(m.len).expect("mapping overflows");
                assert!(end <= fs.g.blocks_count, "block {} maps to {}+{} past the {} blocks of the filesystem", idx, m.phys, m.len, fs.g.blocks_count);
            }
        }
    }
});

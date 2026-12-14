//! jbd2 journal replay (src/ext2/journal.rs, the kernel's code) at mount: a corrupt or
//! hostile journal on an untrusted disk. The journal inode's blocks come from an extent
//! tree (src/ext2/extents.rs) that is fuzzed too.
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
struct Input {
    bs_sel: u8,
    extra_blocks: u16,
    /// Give the journal a sane superblock header (magic, v2, block size), so the fuzzer
    /// spends its time on the log itself.
    fix_sb: bool,
    /// The journal inode's own i_block (else: one extent, journal block i at disk block 1 + i).
    iblock: Option<[u8; 60]>,
    image: Vec<u8>,
}

fn be(b: &mut [u8], o: usize, v: u32) { b[o..o + 4].copy_from_slice(&v.to_be_bytes()); }

fuzz_target!(|inp: Input| {
    let bs = 1024usize << (inp.bs_sel % 3);
    let mut image = inp.image;
    image.truncate(256 * bs);
    let nblocks = (image.len() / bs) as u64;
    if nblocks < 2 { return; }
    if inp.fix_sb {
        let sb = &mut image[bs..2 * bs];
        be(sb, 0, 0xC03B_3998);
        be(sb, 4, 4);
        be(sb, 12, bs as u32);
        // A log to replay: s_maxlen within the journal, s_first 1, s_start somewhere in it.
        let jlen = (nblocks - 1) as u32;
        be(sb, 16, jlen);
        be(sb, 20, 1);
        let start = 1 + u32::from_be_bytes(sb[28..32].try_into().unwrap()) % jlen.saturating_sub(1).max(1);
        be(sb, 28, start);
    }
    let blocks_count = nblocks + inp.extra_blocks as u64 % 64;
    let mut raw = vec![0u8; 256];
    raw[0..2].copy_from_slice(&0o100600u16.to_le_bytes());
    raw[32..36].copy_from_slice(&EXTENTS_FL.to_le_bytes());
    let ib = match inp.iblock {
        Some(b) => b,
        None => {
            let mut b = [0u8; 60];
            b[0..2].copy_from_slice(&0xF30Au16.to_le_bytes());
            b[2..4].copy_from_slice(&1u16.to_le_bytes());
            b[4..6].copy_from_slice(&4u16.to_le_bytes());
            b[16..18].copy_from_slice(&((nblocks - 1).min(32768) as u16).to_le_bytes());
            b[20..24].copy_from_slice(&1u32.to_le_bytes());
            b
        }
    };
    raw[40..100].copy_from_slice(&ib);
    let mut inodes = BTreeMap::new();
    inodes.insert(8, RawInode(raw));
    let fs = Arc::new(Ext2Fs {
        g: Geometry { bs, blocks_count, filetype: true },
        image, inodes, overlay: Overlay::new(),
    });
    if let Ok(overlay) = journal::replay(&fs, 8, "fuzz") {
        for (&nr, d) in &overlay {
            assert!(nr != 0 && nr < blocks_count, "journal replayed block {} outside the filesystem", nr);
            assert_eq!(d.len(), bs, "replayed block {} is {} bytes", nr, d.len());
        }
    }
});

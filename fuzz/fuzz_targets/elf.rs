//! The ELF loader's parser (src/elf.rs) the way execve uses it (src/mm/exec.rs
//! read_headers): the first page of the file, extended to the end of the program
//! headers, checked against the file size. Asserts what map_image relies on.
#![no_main]
extern crate alloc;
include!(concat!(env!("OUT_DIR"), "/mod_elf.rs"));

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = elf::parse(data);

    // read_headers(): size = the file's size, hdr = its first page (or up to the end of
    // the program headers, at most 64 KiB).
    let size = data.len() as u64;
    let mut hdr = &data[..data.len().min(4096)];
    let phend = elf::header_end(hdr).unwrap_or(0);
    if phend > hdr.len() as u64 && phend <= size && phend <= 64 * 1024 { hdr = &data[..phend as usize]; }
    let Ok(e) = elf::parse_header(hdr, size) else { return };
    for h in &e.headers {
        if h.kind == elf::PT_LOAD || h.kind == elf::PT_INTERP {
            assert!(h.filesz <= h.memsz);
            assert!(h.offset.checked_add(h.filesz).is_some_and(|end| end <= size), "segment data outside the file");
        }
    }
    if let Some((lo, hi)) = e.span() { assert!(lo <= hi, "span {:#x}..{:#x}", lo, hi); }
    let _ = e.phdr_vaddr();
    let _ = e.interp();
    let _ = e.is_dyn();
    assert_eq!(e.headers.len(), e.phnum as usize);
});

//! ACPI static tables (src/acpi.rs, the kernel's code): the table parsers on their own,
//! and the whole parse() walking RSDP -> RSDT/XSDT -> tables over a fake physical memory.
#![no_main]
extern crate alloc;
#[macro_use]
#[path = "../shim/kernel.rs"]
mod kshim;
#[allow(unused_imports)]
pub use kshim::*;
include!(concat!(env!("OUT_DIR"), "/mod_acpi.rs"));

use libfuzzer_sys::arbitrary::{self, Arbitrary};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
enum Sig { Apic, Mcfg, Hpet, Facp, Other([u8; 4]) }

#[derive(Arbitrary, Debug)]
struct Table { sig: Sig, revision: u8, len_delta: Option<i16>, fix_csum: bool, body: Vec<u8> }

#[derive(Arbitrary, Debug)]
struct Input {
    /// The parsers alone, on one table (parse() only gives them >= 36 checksummed bytes).
    direct: Option<(u8, Vec<u8>)>,
    rev2: bool,
    bios_scan: bool,
    tables: Vec<Table>,
    bogus_ptrs: Vec<u64>,
    poke: Vec<(u32, u8)>,
}

const MEM: usize = 0x11_0000;
const RSDP: usize = 0xE_0000;
const ROOT: usize = 0x1000;
const TABLES: usize = 0x2000;

fn fix(b: &mut [u8], at: usize) { b[at] = 0; let s = b.iter().fold(0u8, |a, &x| a.wrapping_add(x)); b[at] = 0u8.wrapping_sub(s); }

fuzz_target!(|inp: Input| {
    if let Some((which, mut t)) = inp.direct {
        if t.len() < 36 { t.resize(36, 0); }
        match which % 4 {
            0 => { let _ = acpi::__fuzz::madt(&t); }
            1 => { let _ = acpi::__fuzz::mcfg(&t); }
            2 => { let _ = acpi::__fuzz::hpet(&t); }
            _ => { let _ = acpi::__fuzz::fadt(&t); }
        }
        return;
    }
    let mut mem = vec![0u8; MEM];
    let mut ptrs: Vec<u64> = Vec::new();
    let mut at = TABLES;
    for t in inp.tables.iter().take(8) {
        let body = &t.body[..t.body.len().min(0x2000)];
        let len = 36 + body.len();
        let sig: [u8; 4] = match t.sig { Sig::Apic => *b"APIC", Sig::Mcfg => *b"MCFG", Sig::Hpet => *b"HPET", Sig::Facp => *b"FACP", Sig::Other(s) => s };
        let tb = &mut mem[at..at + len];
        tb[0..4].copy_from_slice(&sig);
        let hl = (len as i64 + t.len_delta.unwrap_or(0) as i64).max(0) as u32;
        tb[4..8].copy_from_slice(&hl.to_le_bytes());
        tb[8] = t.revision;
        tb[36..].copy_from_slice(body);
        if t.fix_csum { fix(&mut tb[..len.min(hl as usize).max(36)], 9); }
        ptrs.push(at as u64);
        at = (at + len + 15) & !15;
    }
    ptrs.extend(inp.bogus_ptrs.iter().take(4));
    // Root table.
    let xsdt = inp.rev2;
    let w = if xsdt { 8 } else { 4 };
    let rlen = 36 + w * ptrs.len();
    mem[ROOT..ROOT + 4].copy_from_slice(if xsdt { b"XSDT" } else { b"RSDT" });
    mem[ROOT + 4..ROOT + 8].copy_from_slice(&(rlen as u32).to_le_bytes());
    for (i, p) in ptrs.iter().enumerate() {
        let o = ROOT + 36 + w * i;
        if xsdt { mem[o..o + 8].copy_from_slice(&p.to_le_bytes()); } else { mem[o..o + 4].copy_from_slice(&(*p as u32).to_le_bytes()); }
    }
    fix(&mut mem[ROOT..ROOT + rlen], 9);
    // RSDP.
    let r = &mut mem[RSDP..RSDP + 36];
    r[0..8].copy_from_slice(b"RSD PTR ");
    r[9..15].copy_from_slice(b"FUZZOS");
    r[15] = if xsdt { 2 } else { 0 };
    r[16..20].copy_from_slice(&(ROOT as u32).to_le_bytes());
    r[20..24].copy_from_slice(&36u32.to_le_bytes());
    if xsdt { r[24..32].copy_from_slice(&(ROOT as u64).to_le_bytes()); }
    fix(&mut r[..20], 8);
    if xsdt { fix(&mut r[..36], 32); }
    for &(a, v) in inp.poke.iter().take(16) { let a = a as usize % MEM; mem[a] = v; }

    memory::set_phys(&mem);
    let res = if inp.bios_scan { acpi::parse(None) } else { acpi::parse(Some(RSDP as u64)) };
    if let Ok(a) = res {
        let _ = a.summary();
        for irq in 0..16 { let _ = a.isa_irq(irq); }
    }
    memory::set_phys(&[]);
});

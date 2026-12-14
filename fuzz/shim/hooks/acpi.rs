/// Fuzz entry points (appended to src/acpi.rs by fuzz/build.rs): the private table
/// parsers, which `parse` only calls on checksummed tables of at least 36 bytes.
pub mod __fuzz {
    pub fn madt(t: &[u8]) -> super::Madt { super::parse_madt(t) }
    pub fn mcfg(t: &[u8]) -> alloc::vec::Vec<super::McfgEntry> { super::parse_mcfg(t) }
    pub fn hpet(t: &[u8]) -> Option<super::Hpet> { super::parse_hpet(t) }
    pub fn fadt(t: &[u8]) -> super::Fadt { super::parse_fadt(t) }
}

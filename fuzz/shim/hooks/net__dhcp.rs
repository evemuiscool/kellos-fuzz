// Fuzz introspection (appended to src/net/dhcp.rs by fuzz/build.rs).
impl Dhcp {
    pub fn __fuzz_xid(&self) -> u32 { self.xid }
}

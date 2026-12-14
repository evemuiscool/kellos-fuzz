//! DHCP reply parsing (src/net/dhcp.rs parse) on arbitrary datagrams, and build->parse
//! round trips.
#![no_main]
extern crate alloc;
#[macro_use]
#[path = "../shim/kernel.rs"]
mod kshim;
#[allow(unused_imports)]
pub use kshim::*;
include!(concat!(env!("OUT_DIR"), "/mod_net.rs"));

use libfuzzer_sys::fuzz_target;
use net::dhcp;

fuzz_target!(|data: &[u8]| {
    if let Some(r) = dhcp::parse(data) {
        assert!(r.kind != 0);
        let _ = dhcp::prefix_len(r.opts.mask);
    }
    // Our own requests turned into replies must parse back.
    if data.len() >= 19 {
        let xid = u32::from_be_bytes(data[0..4].try_into().unwrap());
        let mac: [u8; 6] = data[4..10].try_into().unwrap();
        let ip: [u8; 4] = data[10..14].try_into().unwrap();
        let kind = data[14] | 1;
        let m = dhcp::build(kind, xid, mac, ip, (data[15] & 1 != 0).then_some(ip), (data[15] & 2 != 0).then_some(ip));
        assert!(m.len() >= 300);
        let mut reply = m.clone();
        reply[0] = 2;
        let r = dhcp::parse(&reply).expect("our own message must parse");
        assert_eq!((r.kind, r.xid, r.chaddr), (kind, xid, mac));
    }
});

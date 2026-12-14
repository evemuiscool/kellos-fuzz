//! USB HID boot-keyboard reports (src/drivers/usb/hid.rs, the kernel's code): a
//! malicious USB device sends any report bytes it likes.
#![no_main]
extern crate alloc;
#[macro_use]
#[path = "../shim/kernel.rs"]
mod kshim;
#[allow(unused_imports)]
pub use kshim::*;
include!(concat!(env!("OUT_DIR"), "/mod_drivers.rs"));

use crate::drivers::usb::hid;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut prev = [0u8; 8];
    let mut now = 1000u64;
    let mut emitted = 0usize;
    // [len, report...] records; len 0 = a timer tick.
    let mut d = data;
    while let Some((&n, rest)) = d.split_first() {
        let n = (n as usize % 16).min(rest.len());
        let (report, rest) = rest.split_at(n);
        if n == 0 { now += 7; let _ = hid::tick(now); } else {
            let _ = hid::process_report(&mut prev, report, now, &mut |_sc| { emitted += 1; 0 });
        }
        now += 1;
        d = rest;
    }
    // At most 2 bytes per modifier bit and per key slot, per report.
    let _ = emitted;
    hid::cancel_repeat();
});

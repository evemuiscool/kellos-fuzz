//! One TCP connection (src/net/tcp.rs Tcb) against a scripted peer: segments with
//! sequence numbers in or around the window, user reads/writes/close, and timers.
//! Checks the Tcb's invariants after every step, and that Segment::parse inverts build.
#![no_main]
extern crate alloc;
#[macro_use]
#[path = "../shim/kernel.rs"]
mod kshim;
#[allow(unused_imports)]
pub use kshim::*;
include!(concat!(env!("OUT_DIR"), "/mod_net.rs"));

use libfuzzer_sys::arbitrary::{self, Arbitrary};
use libfuzzer_sys::fuzz_target;
use net::tcp::{self, Out, Segment, Tcb};

#[derive(Arbitrary, Debug, Clone, Copy)]
enum Seq { Rel(i16), Abs(u32) }

#[derive(Arbitrary, Debug)]
enum Op {
    Seg { seq: Seq, ack: Seq, flags: u8, wnd: u16, mss: Option<u16>, data: Vec<u8> },
    /// Acknowledge everything outstanding (and maybe send data/FIN back).
    AckAll { flags: u8, wnd: u16, data: Vec<u8> },
    RawSeg(Vec<u8>),
    Output,
    Timer(u16),
    Queue(Vec<u8>),
    QueueBig(u16),
    Read(u16),
    Close,
}

#[derive(Arbitrary, Debug)]
struct Input { iss: u32, passive: bool, peer_iss: u32, syn_mss: Option<u16>, syn_wnd: u16, ops: Vec<Op> }

fn rel(base: u32, s: Seq) -> u32 { match s { Seq::Rel(d) => base.wrapping_add(d as i32 as u32), Seq::Abs(v) => v } }

fn seg_bytes(seq: u32, ack: u32, flags: u8, wnd: u16, mss: Option<u16>, data: &[u8]) -> Vec<u8> {
    let opts: Vec<u8> = match mss { Some(m) => { let b = m.to_be_bytes(); vec![2, 4, b[0], b[1]] } None => vec![] };
    let hlen = 20 + opts.len();
    let mut t = vec![0u8; 20];
    t[4..8].copy_from_slice(&seq.to_be_bytes());
    t[8..12].copy_from_slice(&ack.to_be_bytes());
    t[12] = ((hlen / 4) as u8) << 4;
    t[13] = flags;
    t[14..16].copy_from_slice(&wnd.to_be_bytes());
    t.extend_from_slice(&opts);
    t.extend_from_slice(data);
    t
}

fn check_out(out: &[Out]) {
    for o in out {
        assert!(o.data.len() <= 1460, "segment of {} bytes exceeds the MSS", o.data.len());
        // build() and parse() must agree.
        let b = tcp::build(1, 2, o.seq, o.ack, o.flags, o.wnd, &o.data, [10, 0, 2, 2]);
        let s = Segment::parse(&b);
        assert_eq!((s.seq, s.ack, s.flags, s.wnd, s.data), (o.seq, o.ack, o.flags, o.wnd, &o.data[..]));
        if o.flags & tcp::SYN != 0 { assert_eq!(s.mss, Some(1460)); }
    }
}

fuzz_target!(|inp: Input| {
    task::timer::set_ticks(1_000_000);
    let mut out = Vec::new();
    let mut t = if inp.passive {
        let b = seg_bytes(inp.peer_iss, 0, tcp::SYN, inp.syn_wnd, inp.syn_mss, &[]);
        Tcb::accept_syn(inp.iss, &Segment::parse(&b), &mut out)
    } else {
        let mut t = Tcb::new(inp.iss);
        t.connect();
        t.timer(&mut out);
        t
    };
    check_out(&out);
    t.__fuzz_check();
    let mut rx_total = 0usize;
    for op in inp.ops.into_iter().take(256) {
        out.clear();
        let (_una, nxt, rcv) = t.__fuzz_seqs();
        match op {
            Op::Seg { seq, ack, flags, wnd, mss, data } => {
                let b = seg_bytes(rel(rcv, seq), rel(nxt, ack), flags, wnd, mss, &data);
                t.input(&Segment::parse(&b), &mut out);
            }
            Op::AckAll { flags, wnd, data } => {
                let b = seg_bytes(rcv, nxt, flags | tcp::ACK, wnd, None, &data);
                t.input(&Segment::parse(&b), &mut out);
            }
            Op::RawSeg(mut b) => {
                if b.len() < 20 { b.resize(20, 0); }
                t.input(&Segment::parse(&b), &mut out);
            }
            Op::Output => t.output(&mut out),
            Op::Timer(ms) => { task::timer::advance(ms as u64 * 8); t.timer(&mut out); }
            Op::Queue(d) => { if let Ok(Some(n)) = t.queue(&d) { assert!(n <= d.len()); } }
            Op::QueueBig(n) => { let _ = t.queue(&vec![0xAB; n as usize * 2]); }
            Op::Read(n) => {
                let mut buf = vec![0u8; n as usize];
                if let Ok(Some(k)) = t.read(&mut buf) { assert!(k <= buf.len()); rx_total += k; }
            }
            Op::Close => t.close(),
        }
        t.output(&mut out);
        check_out(&out);
        t.__fuzz_check();
        let _ = (t.poll_state(), t.connect_result(), t.finished(), t.timer_active(), t.established());
    }
    let _ = rx_total;
});

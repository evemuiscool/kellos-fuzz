//! The whole network stack (src/net/mod.rs, tcp.rs, dhcp.rs) driven from both sides:
//! frames from the wire (remote attacker) and socket calls (local user), with timers.
//! Everything the kernel transmits is checked (checksums, lengths, MTU), and the
//! sockets' invariants after every step.
#![no_main]
extern crate alloc;
#[macro_use]
#[path = "../shim/kernel.rs"]
mod kshim;
#[allow(unused_imports)]
pub use kshim::*;
include!(concat!(env!("OUT_DIR"), "/mod_net.rs"));
#[path = "../shim/pkt.rs"]
mod pkt;

use libfuzzer_sys::arbitrary::{self, Arbitrary};
use libfuzzer_sys::fuzz_target;
use net::__fuzz as nf;

const PEER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];

#[derive(Arbitrary, Debug, Clone, Copy)]
enum Peer { Gateway, OnLink(u8), OffLink([u8; 4]), Loopback, Broadcast, Zero }
impl Peer {
    fn ip(self) -> [u8; 4] {
        match self {
            Peer::Gateway => nf::GATEWAY,
            Peer::OnLink(h) => [10, 0, 2, h],
            Peer::OffLink(ip) => ip,
            Peer::Loopback => [127, 0, 0, 1],
            Peer::Broadcast => [255; 4],
            Peer::Zero => [0; 4],
        }
    }
}

#[derive(Arbitrary, Debug, Clone, Copy)]
enum Dst { Us, Broadcast, SubnetBroadcast, Loopback, Other([u8; 4]) }
impl Dst {
    fn ip(self) -> [u8; 4] {
        match self {
            Dst::Us => nf::OUR_IP,
            Dst::Broadcast => [255; 4],
            Dst::SubnetBroadcast => [10, 0, 2, 255],
            Dst::Loopback => [127, 0, 0, 1],
            Dst::Other(ip) => ip,
        }
    }
}

/// A port: one of our sockets' (by index), or any.
#[derive(Arbitrary, Debug, Clone, Copy)]
enum Port { Socket(u8), Any(u16) }

/// A sequence number: relative to the connection's state (in window), or absolute.
#[derive(Arbitrary, Debug, Clone, Copy)]
enum Seq { Rel(i16), Abs(u32) }

#[derive(Arbitrary, Debug)]
enum Op {
    // ---- from the wire ----
    Raw(Vec<u8>),
    Arp { op: u16, peer: Peer, mac_low: u8, for_us: bool, short: bool },
    Ip { peer: Peer, dst: Dst, proto: u8, frag: u16, opts: Vec<u8>, payload: Vec<u8>, total_delta: Option<i16> },
    Icmp { peer: Peer, ty: u8, code: u8, id: Port, data: Vec<u8> },
    Udp { peer: Peer, dst: Dst, sport: u16, dport: Port, data: Vec<u8>, csum: bool, len_delta: Option<i8> },
    Tcp { peer: Peer, sport: u16, dport: Port, seq: Seq, ack: Seq, flags: u8, wnd: u16, opts: Vec<u8>, data: Vec<u8>, bad_csum: bool },
    /// A reply to whatever the stack last sent on that connection (keeps handshakes going).
    TcpReply { sock: u8, flags: u8, wnd: u16, data: Vec<u8> },
    Dhcp { kind: u8, yiaddr: [u8; 4], right_xid: bool, opts: Vec<(u8, Vec<u8>)>, tail: Vec<u8> },
    // ---- socket calls ----
    Socket { ty: u8, proto: u8 },
    Bind { s: u8, port: u16 },
    Listen { s: u8, backlog: u16 },
    Connect { s: u8, peer: Peer, port: u16 },
    Accept { s: u8 },
    Send { s: u8, data: Vec<u8>, to: Option<(Peer, u16)> },
    Recv { s: u8, len: u16 },
    Close { s: u8 },
    Query { s: u8 },
    SetRcvtimeo { s: u8, ms: u64 },
    Describe,
    // ---- time and link ----
    Advance(u16),
    Poll,
    Link(bool),
    ForceRenew,
    Loopback(Vec<u8>),
}

#[derive(Arbitrary, Debug)]
struct Input { seed: u64, configured: bool, netconsole: bool, ops: Vec<Op> }

struct H { socks: Vec<u32>, last_tx: Vec<pkt::TxTcp> }

impl H {
    fn sock(&self, i: u8) -> Option<u32> {
        if self.socks.is_empty() { None } else { Some(self.socks[i as usize % self.socks.len()]) }
    }
    fn port(&self, p: Port) -> u16 {
        match p { Port::Any(n) => n, Port::Socket(i) => self.sock(i).map(net::local_port).unwrap_or(80) }
    }
    fn frame_ip(&self, ip: &[u8]) {
        let mut f = pkt::eth(nf::MAC, PEER_MAC, 0x0800, ip);
        f.truncate(1514); // no NIC hands over more than the MTU
        nf::rx(f);
    }
    fn drain(&mut self) {
        for f in nf::take_tx() {
            if let Some(t) = pkt::check_tx(&f, nf::MAC) {
                self.last_tx.push(t);
                if self.last_tx.len() > 64 { self.last_tx.remove(0); }
            }
        }
    }
}

fn rel(base: u32, s: Seq) -> u32 { match s { Seq::Rel(d) => base.wrapping_add(d as i32 as u32), Seq::Abs(v) => v } }

fuzz_target!(|inp: Input| {
    syscall::seed_rand(inp.seed);
    task::timer::set_ticks(1_000_000);
    nf::reset(inp.seed, inp.configured, inp.netconsole.then_some((nf::GATEWAY, 6666)));
    let mut h = H { socks: Vec::new(), last_tx: Vec::new() };

    for op in inp.ops.into_iter().take(128) {
        match op {
            Op::Raw(mut f) => { f.truncate(1514); nf::rx(f); }
            Op::Arp { op, peer, mac_low, for_us, short } => {
                let mut p = vec![0, 1, 8, 0, 6, 4];
                p.extend_from_slice(&op.to_be_bytes());
                p.extend_from_slice(&[2, 0, 0, 0, 0, mac_low]);
                p.extend_from_slice(&peer.ip());
                p.extend_from_slice(&[0; 6]);
                p.extend_from_slice(&if for_us { nf::OUR_IP } else { [10, 0, 2, 99] });
                if short { p.truncate(27); }
                nf::rx(pkt::eth([0xFF; 6], PEER_MAC, 0x0806, &p));
            }
            Op::Ip { peer, dst, proto, frag, opts, payload, total_delta } => {
                let mut ip = pkt::ipv4(peer.ip(), dst.ip(), proto, frag, &opts, &payload);
                if let Some(d) = total_delta {
                    let t = (u16::from_be_bytes([ip[2], ip[3]]) as i32 + d as i32).clamp(0, 65535) as u16;
                    ip[2..4].copy_from_slice(&t.to_be_bytes());
                }
                h.frame_ip(&ip);
            }
            Op::Icmp { peer, ty, code, id, data } => {
                let mut m = vec![ty, code, 0, 0];
                m.extend_from_slice(&h.port(id).to_be_bytes());
                m.extend_from_slice(&[0, 1]);
                m.extend_from_slice(&data);
                let c = pkt::csum(&[&m]);
                m[2..4].copy_from_slice(&c.to_be_bytes());
                h.frame_ip(&pkt::ipv4(peer.ip(), nf::OUR_IP, 1, 0, &[], &m));
            }
            Op::Udp { peer, dst, sport, dport, data, csum, len_delta } => {
                let (src, dst) = (peer.ip(), dst.ip());
                let mut u = pkt::udp(src, dst, sport, h.port(dport), &data, csum);
                if let Some(d) = len_delta {
                    let l = (u16::from_be_bytes([u[4], u[5]]) as i32 + d as i32).clamp(0, 65535) as u16;
                    u[4..6].copy_from_slice(&l.to_be_bytes());
                }
                h.frame_ip(&pkt::ipv4(src, dst, 17, 0, &[], &u));
            }
            Op::Tcp { peer, sport, dport, seq, ack, flags, wnd, opts, data, bad_csum } => {
                let (mut src, mut sport) = (peer.ip(), sport);
                let lport = h.port(dport);
                let (mut sbase, mut abase) = (0, 0);
                if let Port::Socket(i) = dport {
                    if let Some(id) = h.sock(i) {
                        if let Some((ip, p)) = net::peer(id) { src = ip; sport = p; }
                        if let Some((_una, nxt, rcv)) = nf::tcp_seqs(id) { sbase = rcv; abase = nxt; }
                    }
                }
                let mut t = pkt::tcp(src, nf::OUR_IP, sport, lport, rel(sbase, seq), rel(abase, ack), flags, wnd, &opts, &data);
                if bad_csum { t[16] ^= 0x55; }
                h.frame_ip(&pkt::ipv4(src, nf::OUR_IP, 6, 0, &[], &t));
            }
            Op::TcpReply { sock, flags, wnd, data } => {
                let Some(id) = h.sock(sock) else { continue };
                let lport = net::local_port(id);
                let Some(t) = h.last_tx.iter().rev().find(|t| t.sport == lport).copied() else { continue };
                let syn_fin = (t.flags & 0x03 != 0) as u32;
                let ack = t.seq.wrapping_add(t.len as u32 + syn_fin);
                let seg = pkt::tcp(t.dst, t.src, t.dport, t.sport, t.ack, ack, flags, wnd, &[], &data);
                h.frame_ip(&pkt::ipv4(t.dst, t.src, 6, 0, &[], &seg));
            }
            Op::Dhcp { kind, yiaddr, right_xid, opts, tail } => {
                let mut m = vec![0u8; 240];
                m[0] = 2;
                m[1] = 1;
                m[2] = 6;
                let xid = if right_xid { nf::dhcp_xid() } else { 0x1234_5678 };
                m[4..8].copy_from_slice(&xid.to_be_bytes());
                m[16..20].copy_from_slice(&yiaddr);
                m[28..34].copy_from_slice(&nf::MAC);
                m[236..240].copy_from_slice(&[99, 130, 83, 99]);
                m.extend_from_slice(&[53, 1, kind]);
                for (code, v) in opts.iter().take(16) {
                    m.push(*code);
                    m.push(v.len().min(255) as u8);
                    m.extend_from_slice(&v[..v.len().min(255)]);
                }
                m.extend_from_slice(&tail);
                let u = pkt::udp(nf::GATEWAY, [255; 4], 67, 68, &m, true);
                h.frame_ip(&pkt::ipv4(nf::GATEWAY, [255; 4], 17, 0, &[], &u));
            }
            Op::Socket { ty, proto } => {
                if h.socks.len() < 32 {
                    if let Ok(id) = net::socket(ty as u32 % 4, proto as u32 % 20) { h.socks.push(id); }
                }
            }
            Op::Bind { s, port } => { if let Some(id) = h.sock(s) { let _ = net::bind(id, port); } }
            Op::Listen { s, backlog } => { if let Some(id) = h.sock(s) { let _ = net::listen(id, backlog as usize); } }
            Op::Connect { s, peer, port } => { if let Some(id) = h.sock(s) { let _ = net::connect(id, peer.ip(), port); } }
            Op::Accept { s } => {
                if let Some(id) = h.sock(s) {
                    if let Ok(Some((cid, _, _))) = net::accept(id) { if h.socks.len() < 64 { h.socks.push(cid); } }
                }
            }
            Op::Send { s, data, to } => {
                if let Some(id) = h.sock(s) { let _ = net::send(id, &data, to.map(|(p, port)| (p.ip(), port))); }
            }
            Op::Recv { s, len } => {
                if let Some(id) = h.sock(s) {
                    let mut buf = vec![0u8; len as usize];
                    if let Ok(Some((n, _, _))) = net::recv(id, &mut buf) { assert!(n <= buf.len()); }
                }
            }
            Op::Close { s } => {
                if let Some(id) = h.sock(s) { net::close(id); h.socks.retain(|&x| x != id); }
            }
            Op::Query { s } => {
                if let Some(id) = h.sock(s) {
                    let _ = net::poll_state(id);
                    let _ = net::connect_result(id);
                    let _ = net::peer(id);
                    let _ = net::rcvtimeo(id);
                }
            }
            Op::SetRcvtimeo { s, ms } => { if let Some(id) = h.sock(s) { let _ = net::set_rcvtimeo(id, ms); } }
            Op::Describe => { let _ = net::describe(); let _ = net::busy(); }
            Op::Advance(ms) => { task::timer::advance(ms as u64 * 16); net::poll(); }
            Op::Poll => net::poll(),
            Op::Link(up) => nf::set_link(up),
            Op::ForceRenew => nf::dhcp_force_renew(),
            Op::Loopback(p) => nf::handle_ip_loopback(&p),
        }
        net::poll();
        h.drain();
        nf::check();
    }
    // Let every timer run out: retransmissions, TIME_WAIT, ARP and DHCP retries.
    for _ in 0..8 { task::timer::advance(5_000); net::poll(); h.drain(); nf::check(); }
});

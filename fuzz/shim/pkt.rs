//! Packet building and checking for the network targets. Independent of the kernel's
//! code (its own RFC 1071 checksum), so it doubles as an oracle for what the kernel sends.
#![allow(dead_code)]

pub fn csum(chunks: &[&[u8]]) -> u16 {
    let mut bytes = Vec::new();
    for c in chunks { bytes.extend_from_slice(c); }
    if bytes.len() % 2 == 1 { bytes.push(0); }
    let mut sum: u64 = bytes.chunks(2).map(|w| u16::from_be_bytes([w[0], w[1]]) as u64).sum();
    while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16); }
    !(sum as u16)
}

pub fn eth(dst: [u8; 6], src: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(14 + payload.len());
    f.extend_from_slice(&dst);
    f.extend_from_slice(&src);
    f.extend_from_slice(&ethertype.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// IPv4 with a correct header checksum. `opts` (padded to 4 bytes, max 40) go in the header.
pub fn ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, frag: u16, opts: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut o = opts[..opts.len().min(40)].to_vec();
    while o.len() % 4 != 0 { o.push(0); }
    let hlen = 20 + o.len();
    let total = (hlen + payload.len()).min(65535);
    let mut p = Vec::with_capacity(total);
    p.push(0x40 | (hlen / 4) as u8);
    p.push(0);
    p.extend_from_slice(&(total as u16).to_be_bytes());
    p.extend_from_slice(&[0x12, 0x34]);
    p.extend_from_slice(&frag.to_be_bytes());
    p.extend_from_slice(&[64, proto, 0, 0]);
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    p.extend_from_slice(&o);
    let c = csum(&[&p[..hlen]]);
    p[10..12].copy_from_slice(&c.to_be_bytes());
    p.extend_from_slice(&payload[..total - hlen]);
    p
}

pub fn tcp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, wnd: u16, opts: &[u8], data: &[u8]) -> Vec<u8> {
    let mut o = opts[..opts.len().min(40)].to_vec();
    while o.len() % 4 != 0 { o.push(0); }
    let hlen = 20 + o.len();
    let mut t = Vec::with_capacity(hlen + data.len());
    t.extend_from_slice(&sport.to_be_bytes());
    t.extend_from_slice(&dport.to_be_bytes());
    t.extend_from_slice(&seq.to_be_bytes());
    t.extend_from_slice(&ack.to_be_bytes());
    t.push(((hlen / 4) as u8) << 4);
    t.push(flags);
    t.extend_from_slice(&wnd.to_be_bytes());
    t.extend_from_slice(&[0, 0, 0, 0]);
    t.extend_from_slice(&o);
    t.extend_from_slice(data);
    let len = (t.len() as u16).to_be_bytes();
    let c = csum(&[&src, &dst, &[0, 6], &len, &t]);
    t[16..18].copy_from_slice(&c.to_be_bytes());
    t
}

pub fn udp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, data: &[u8], with_csum: bool) -> Vec<u8> {
    let len = 8 + data.len();
    let mut u = Vec::with_capacity(len);
    u.extend_from_slice(&sport.to_be_bytes());
    u.extend_from_slice(&dport.to_be_bytes());
    u.extend_from_slice(&(len as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(data);
    if with_csum {
        let c = csum(&[&src, &dst, &[0, 17], &(len as u16).to_be_bytes(), &u]);
        u[6..8].copy_from_slice(&(if c == 0 { 0xFFFF } else { c }).to_be_bytes());
    }
    u
}

/// A TCP segment the kernel sent.
#[derive(Debug, Clone, Copy)]
pub struct TxTcp { pub src: [u8; 4], pub dst: [u8; 4], pub sport: u16, pub dport: u16, pub seq: u32, pub ack: u32, pub flags: u8, pub len: usize }

/// Check a frame the kernel transmitted; returns its TCP header if it is a TCP segment.
/// Panics (= a finding) on malformed output.
pub fn check_tx(f: &[u8], our_mac: [u8; 6]) -> Option<TxTcp> {
    assert!(f.len() >= 60, "runt frame sent ({} bytes)", f.len());
    assert!(f.len() <= 1514, "frame of {} bytes exceeds the Ethernet MTU", f.len());
    assert_eq!(f[6..12], our_mac, "frame sent with a foreign source MAC");
    let ty = u16::from_be_bytes([f[12], f[13]]);
    let p = &f[14..];
    match ty {
        0x0806 => { assert!(p.len() >= 28, "short ARP sent"); None }
        0x0800 => {
            assert_eq!(p[0], 0x45, "IP header we send has no options");
            assert_eq!(csum(&[&p[..20]]), 0, "bad IP header checksum sent");
            let total = u16::from_be_bytes([p[2], p[3]]) as usize;
            assert!(total >= 20 && total <= p.len(), "IP total length {} vs {} bytes in frame", total, p.len());
            let (src, dst): ([u8; 4], [u8; 4]) = (p[12..16].try_into().unwrap(), p[16..20].try_into().unwrap());
            let body = &p[20..total];
            match p[9] {
                6 => {
                    assert!(body.len() >= 20, "short TCP segment sent");
                    let len = (body.len() as u16).to_be_bytes();
                    assert_eq!(csum(&[&src, &dst, &[0, 6], &len, body]), 0, "bad TCP checksum sent");
                    let off = (body[12] >> 4) as usize * 4;
                    assert!(off >= 20 && off <= body.len(), "bad TCP data offset sent");
                    Some(TxTcp {
                        src, dst,
                        sport: u16::from_be_bytes([body[0], body[1]]), dport: u16::from_be_bytes([body[2], body[3]]),
                        seq: u32::from_be_bytes(body[4..8].try_into().unwrap()), ack: u32::from_be_bytes(body[8..12].try_into().unwrap()),
                        flags: body[13], len: body.len() - off,
                    })
                }
                17 => {
                    assert!(body.len() >= 8, "short UDP datagram sent");
                    let ulen = u16::from_be_bytes([body[4], body[5]]) as usize;
                    assert_eq!(ulen, body.len(), "UDP length disagrees with IP length");
                    if body[6] != 0 || body[7] != 0 {
                        assert_eq!(csum(&[&src, &dst, &[0, 17], &(ulen as u16).to_be_bytes(), body]), 0, "bad UDP checksum sent");
                    }
                    None
                }
                1 => { assert_eq!(csum(&[body]), 0, "bad ICMP checksum sent"); None }
                p => panic!("sent IP protocol {}", p),
            }
        }
        t => panic!("sent ethertype {:#x}", t),
    }
}

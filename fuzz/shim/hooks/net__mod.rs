/// Fuzz entry points (appended to src/net/mod.rs by fuzz/build.rs): a fake NIC whose
/// receive queue the harness fills and whose transmitted frames it inspects, and a reset
/// that installs a fresh stack in NET.
pub mod __fuzz {
    use super::*;
    use alloc::boxed::Box;

    pub const MAC: [u8; 6] = [0x52, 0x54, 0, 0x12, 0x34, 0x56];
    pub const OUR_IP: Ip = [10, 0, 2, 15];
    pub const GATEWAY: Ip = [10, 0, 2, 2];

    static RX: spin::Mutex<VecDeque<Vec<u8>>> = spin::Mutex::new(VecDeque::new());
    static TX: spin::Mutex<Vec<Vec<u8>>> = spin::Mutex::new(Vec::new());
    static LINK: spin::Mutex<(bool, Option<bool>)> = spin::Mutex::new((true, None));

    struct FakeNic;
    impl NetDevice for FakeNic {
        fn name(&self) -> String { "fuzz-nic".into() }
        fn mac(&self) -> [u8; 6] { MAC }
        fn link_up(&self) -> bool { LINK.lock().0 }
        fn irq_desc(&self) -> String { "none".into() }
        fn send(&mut self, frame: &[u8]) -> bool {
            let mut tx = TX.lock();
            if tx.len() >= 4096 { tx.remove(0); }
            tx.push(frame.to_vec());
            true
        }
        fn recv(&mut self) -> Option<Vec<u8>> { RX.lock().pop_front() }
        fn poll_link(&mut self) -> Option<bool> { LINK.lock().1.take() }
    }

    /// A fresh stack: optionally already configured as if DHCP had bound 10.0.2.15/24.
    pub fn reset(seed: u64, configured: bool, netconsole: Option<(Ip, u16)>) {
        RX.lock().clear();
        TX.lock().clear();
        *LINK.lock() = (true, None);
        set_config(None);
        let mut dhcp = dhcp::Dhcp::new(seed);
        if configured {
            dhcp.state = dhcp::State::Bound;
            let l = dhcp::Lease { ip: OUR_IP, mask: [255, 255, 255, 0], router: GATEWAY, dns: [10, 0, 2, 3],
                server: GATEWAY, secs: 86400, t1: 43200, t2: 75600 };
            dhcp.lease = l;
            set_config(Some(l));
        }
        let net = Net {
            nic: Box::new(FakeNic), mac: MAC, dhcp, netconsole, nc_cursor: 0, nc_sent: 0,
            arp: BTreeMap::new(), arp_wait: Vec::new(), arp_last_req: BTreeMap::new(),
            sockets: BTreeMap::new(), loopback: VecDeque::new(), next_sock: 1,
            next_port: 49152 + (seed % 10000) as u16, ip_id: seed as u16, stats: Stats::default(),
        };
        *NET.lock() = Some(net);
    }

    pub fn rx(frame: Vec<u8>) { RX.lock().push_back(frame); }
    pub fn take_tx() -> Vec<Vec<u8>> { core::mem::take(&mut *TX.lock()) }
    pub fn set_link(up: bool) { *LINK.lock() = (up, Some(up)); }
    pub fn dhcp_xid() -> u32 { with(|n| Ok(n.dhcp.__fuzz_xid())).unwrap_or(0) }
    pub fn dhcp_force_renew() { let _ = with(|n| { n.dhcp.force_renew(); Ok(()) }); }

    /// The kernel's own frame-level entry points (bypassing the NIC queue).
    pub fn handle_ip_loopback(p: &[u8]) { let _ = with(|n| { n.handle_ip(p, true); Ok(()) }); }

    /// Sequence numbers of TCP socket `id` (snd_una, snd_nxt, rcv_nxt), for the harness
    /// to build in-window segments.
    pub fn tcp_seqs(id: u32) -> Option<(u32, u32, u32)> {
        with(|n| Ok(match n.sockets.get(&id).map(|s| &s.proto) {
            Some(Proto::Tcp(t)) => Some(t.__fuzz_seqs()),
            _ => None,
        })).ok().flatten()
    }

    /// Cross-socket invariants after every step.
    pub fn check() {
        let _ = with(|n| {
            for (id, s) in &n.sockets {
                assert!(*id < n.next_sock, "socket id {} not below next_sock {}", id, n.next_sock);
                if let Proto::Tcp(t) = &s.proto { t.__fuzz_check(); }
                assert!(s.dgrams.len() <= 64, "datagram queue over its limit");
                if let Some(p) = s.parent { let _ = p; }
            }
            Ok(())
        });
    }
}

macro_rules! __fuzz_no_nic {
    ($t:ty) => {
        impl NetDevice for $t {
            fn name(&self) -> String { unreachable!() }
            fn mac(&self) -> [u8; 6] { unreachable!() }
            fn link_up(&self) -> bool { unreachable!() }
            fn irq_desc(&self) -> String { unreachable!() }
            fn send(&mut self, _f: &[u8]) -> bool { unreachable!() }
            fn recv(&mut self) -> Option<Vec<u8>> { unreachable!() }
        }
    };
}
__fuzz_no_nic!(e1000::E1000);
__fuzz_no_nic!(igb::Igb);

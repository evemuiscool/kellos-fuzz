// Fuzz introspection (appended to src/net/tcp.rs by fuzz/build.rs).
impl Tcb {
    pub fn __fuzz_seqs(&self) -> (u32, u32, u32) { (self.snd_una, self.snd_nxt, self.rcv_nxt) }

    /// What the rest of the stack relies on.
    pub fn __fuzz_check(&self) {
        assert!(le(self.snd_una, self.snd_nxt), "snd_una {} past snd_nxt {}", self.snd_una, self.snd_nxt);
        let in_flight = self.snd_nxt.wrapping_sub(self.snd_una) as usize;
        // The SYN or the FIN (never both outstanding) takes one sequence number on top of the data.
        assert!(in_flight <= self.tx.len() + 1, "{} bytes in flight but only {} buffered ({:?})", in_flight, self.tx.len(), self.state);
        assert!(self.rx.len() <= RX_CAP, "rx over capacity");
        assert!(self.tx.len() <= TX_CAP, "tx over capacity");
        assert!(self.peer_mss <= MSS, "peer_mss {} above our MSS", self.peer_mss);
        assert!(self.rto_ms <= 30_000, "rto {} ms", self.rto_ms);
    }
}

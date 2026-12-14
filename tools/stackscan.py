#!/usr/bin/env python3
"""Backtraces of a running rust-os guest, every CPU, through QEMU's gdbstub.

    stackscan.py HOST:PORT KERNEL_ELF [STACK_BYTES]

Start the stub from the QEMU monitor first (`gdbserver tcp:127.0.0.1:PORT`). For each
vCPU this reads RIP and RSP, then scans the stack upwards for words that are return
addresses into kernel text (the bytes before them decode as a call), like Linux's
"unreliable" stack dump, and resolves them with addr2line. The kernel is built without
frame pointers, so this is the cheapest way to see where a hung CPU is.
"""
import socket, struct, subprocess, sys

def text_range(elf):
    out = subprocess.run(["readelf", "-SW", elf], capture_output=True, text=True).stdout
    for line in out.splitlines():
        f = line.split()
        if ".text" in f:
            i = f.index(".text")
            addr, size = int(f[i + 2], 16), int(f[i + 4], 16)
            return addr, addr + size
    raise SystemExit("no .text in " + elf)

class Rsp:
    def __init__(self, hostport):
        h, p = hostport.rsplit(":", 1)
        self.s = socket.create_connection((h, int(p)), timeout=10)
        self.buf = b""
        self.s.sendall(b"\x03")  # stop the guest

    def _read_packet(self):
        while True:
            while b"#" not in self.buf or len(self.buf) < self.buf.index(b"#") + 3:
                self.buf += self.s.recv(65536)
            start = self.buf.find(b"$")
            end = self.buf.index(b"#", start)
            pkt = self.buf[start + 1:end]
            self.buf = self.buf[end + 3:]
            self.s.sendall(b"+")
            return pkt.decode("latin1")

    def cmd(self, c):
        csum = sum(c.encode()) & 0xFF
        self.s.sendall(b"$%s#%02x" % (c.encode(), csum))
        while True:
            r = self._read_packet()
            if r.startswith("O") and r != "OK":  # console output
                continue
            return r

    def threads(self):
        ids, r = [], self.cmd("qfThreadInfo")
        while r.startswith("m"):
            ids += r[1:].split(",")  # "1" or multiprocess "p1.2"
            r = self.cmd("qsThreadInfo")
        return ids

    def regs(self, tid):
        self.cmd("Hg%s" % tid)
        g = bytes.fromhex(self.cmd("g"))
        r = struct.unpack_from("<17Q", g)  # rax rbx rcx rdx rsi rdi rbp rsp r8..r15 rip
        return r[16], r[7], r[6]

    def mem(self, addr, n):
        out = b""
        while n > 0:
            k = min(n, 2048)
            r = self.cmd("m%x,%x" % (addr, k))
            if r.startswith("E") or not r:
                break
            out += bytes.fromhex(r)
            addr += k; n -= k
        return out

def looks_like_call(code_before):
    # call rel32 (e8 xx xx xx xx), call *reg/mem (ff /2 with 2..7 bytes)
    if len(code_before) >= 5 and code_before[-5] == 0xE8:
        return True
    for k in (2, 3, 4, 6, 7):
        if len(code_before) >= k and code_before[-k] == 0xFF and (code_before[-k + 1] >> 3) & 7 == 2:
            return True
    return False

def main():
    hostport, elf = sys.argv[1], sys.argv[2]
    nbytes = int(sys.argv[3]) if len(sys.argv) > 3 else 16384
    lo, hi = text_range(elf)
    g = Rsp(hostport)
    g.cmd("?")
    for n, tid in enumerate(g.threads()):
        rip, rsp, rbp = g.regs(tid)
        addrs = [rip]
        if lo <= rip < hi or rsp >= 0xFFFF800000000000:
            stack = g.mem(rsp, nbytes)
            for i in range(0, len(stack) - 7, 8):
                v = struct.unpack_from("<Q", stack, i)[0]
                if lo <= v < hi:
                    code = g.mem(v - 8, 8)
                    if looks_like_call(code):
                        addrs.append(v)
        print("cpu %d: rip %#x rsp %#x%s" % (n, rip, rsp, "" if lo <= rip < hi else " (user mode)"))
        if not (lo <= rip < hi) and rsp < 0xFFFF800000000000:
            continue
        a2l = subprocess.run(["addr2line", "-f", "-C", "-e", elf] + ["%#x" % (a - (1 if i else 0)) for i, a in enumerate(addrs)],
                             capture_output=True, text=True).stdout.splitlines()
        seen = []
        for i in range(0, len(a2l), 2):
            fn, loc = a2l[i], a2l[i + 1].replace("/home/joel/rust-os/", "")
            line = "  %s %s" % (fn[:110], loc)
            if seen and seen[-1] == line:
                continue
            seen.append(line)
        print("\n".join(seen[:40]))
    g.cmd("D")  # detach: the guest runs on

if __name__ == "__main__":
    main()

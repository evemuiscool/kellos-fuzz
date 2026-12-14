# Fuzzing findings (2 open, 11 total)

Updated 2026-12-14 12:16:41. One row per distinct bug; `hits` counts the crashing inputs that
were folded into it. Reproduce: `cargo +nightly fuzz run <target> bugs/<target>/<id>/repro`
(`repro.min` is the minimized input). After fixing: `./fuzz.sh recheck`.
Trinity rows (target `trinity`, ../trinity.sh): `bugs/trinity/<id>/` holds the seed, the
Trinity arguments, the serial log and, once minimised, `repro.c` (a regression test in
rust-os/tests); `./trinity.sh one <seed>` replays it, `./trinity.sh recheck` re-runs them all.

| status | target | id | kind | location | message | hits | first seen |
|---|---|---|---|---|---|---|---|
| open | trinity | b44f5b819e | hang | `rust_os::mm::syscalls::sys_mlockall` | OOM livelock: 4 children mlockall > RAM, every CPU in ensure_free/scan_lru over unevictable (mlocked) LRU pages; no OOM  | 2 | 2026-12-13 17:20:39 |
| open | trinity | ed1c5c66fb | leak | `heap` | kernel heap keeps 4-8 MB after every Trinity run even after drop_caches (27 MB once); leak or uncached cache: needs per- | 10 | 2026-12-13 17:17:19 |
| FIXED | acpi | c132b4153b | panic | `src/acpi.rs:125` | range end index 40 out of range for slice of length 36 | 1 | 2026-12-10 14:24:56 |
| no-repro | elf | af24208253 | no-repro | `?` | no longer reproduces on the current build | 100 | 2026-12-10 14:25:28 |
| FIXED | trinity | 19c1edeee4 | hang | `rust_os::mm::syscalls::sys_mlockall` | mlock/mlockall populate of MAP_SHARED anon > RAM: unkillable, every CPU frozen (reclaim rescanned whole LRU, IRQs off, p | 1 | 2026-12-13 17:16:47 |
| FIXED | trinity | 56aa206f42 | hang | `rust_os::process::idle_loop` | run did not finish (last: @@ hb 493.75 procs 14) | 1 | 2026-12-13 19:13:55 |
| FIXED | trinity | 6a18be250f | hang | `src/timer.rs (CPU 0 timer softirq)` | CPU 0 timers ~5 s late while a task populates a huge mlocked mapping: syscalls run with IRQs off and populate let none i | 1 | 2026-12-13 18:00:00 |
| FIXED | trinity | a9878bb27f | panic | `src/net/syscalls.rs:287` | attempt to add with overflow | 1 | 2026-12-13 19:02:17 |
| FIXED | trinity | aa4751377a | panic | `src/syscall.rs:1168` | attempt to add with overflow | 6 | 2026-12-13 18:47:22 |
| FIXED | trinity | dc85aab650 | hang | `unkillable` | trinity processes survived SIGKILL (timer storm 791354d; sendfile/read/write copy loops now stop on SIGKILL, repro_sendf | 7 | 2026-12-13 17:28:13 |
| FIXED | trinity | e2a8bf1d36 | panic | `src/syscall.rs:1168` | attempt to multiply with overflow | 249 | 2026-12-13 17:24:41 |

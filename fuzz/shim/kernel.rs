//! Stand-ins for the kernel services the fuzzed modules call (timer, locks, errno,
//! randomness, ...). Each target does:
//!     #[macro_use] #[path = "../shim/kernel.rs"] mod kshim;
//!     pub use kshim::*;
//! so `crate::syscall::errno`, `crate::task::timer`, ... resolve here. A target that
//! includes a real module of the same name (e.g. `ext2`) shadows the stub.
#![allow(dead_code, unused_variables)]

/// Kernel log output: discarded (set FUZZ_LOG=1 to see it while reproducing a crash).
#[macro_export]
macro_rules! serial_println {
    () => {};
    ($($arg:tt)*) => {{
        if $crate::kshim::log_enabled() { eprintln!("{}", format_args!($($arg)*)); }
    }};
}
#[macro_export]
macro_rules! serial_print {
    ($($arg:tt)*) => {{
        if $crate::kshim::log_enabled() { eprint!("{}", format_args!($($arg)*)); }
    }};
}

pub fn log_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("FUZZ_LOG").is_some())
}

pub mod syscall {
    include!(concat!(env!("OUT_DIR"), "/k/errno.rs"));

    use core::sync::atomic::{AtomicU64, Ordering};
    static RNG: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);
    /// Deterministic per fuzz input (targets call `seed_rand` first), so crashes reproduce.
    pub fn seed_rand(s: u64) { RNG.store(s | 1, Ordering::Relaxed); }
    pub fn rand_u64() -> u64 {
        let mut x = RNG.load(Ordering::Relaxed);
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        RNG.store(x, Ordering::Relaxed);
        x
    }
}

pub mod task {
    pub mod timer {
        use core::sync::atomic::{AtomicU64, Ordering};
        static TICKS: AtomicU64 = AtomicU64::new(0);
        /// 1000 Hz, so ticks are milliseconds.
        pub fn ticks() -> u64 { TICKS.load(Ordering::Relaxed) }
        pub fn ms_to_ticks(ms: u64) -> u64 { ms }
        pub fn set_ticks(t: u64) { TICKS.store(t, Ordering::Relaxed) }
        pub fn advance(ms: u64) { TICKS.fetch_add(ms, Ordering::Relaxed); }
    }
    pub mod keyboard {
        pub fn feed_scancode(_sc: u8) -> u8 { 0 }
    }
}

pub mod interrupts {
    pub const IRQ_NONE: u8 = 0;
}

pub mod sync {
    pub type SpinLockNoIrq<T> = spin::Mutex<T>;
    pub type SpinLock<T> = spin::Mutex<T>;
    pub type Mutex<T> = spin::Mutex<T>;
    pub struct WaitQueue;
    impl WaitQueue {
        pub const fn new() -> Self { WaitQueue }
        pub fn wake_all(&self) {}
    }
}

pub mod tasklet {
    pub struct Tasklet;
    impl Tasklet {
        pub const fn new(_name: &'static str, _f: fn()) -> Self { Tasklet }
        pub fn schedule(&self) {}
    }
}

pub mod workqueue {
    pub struct DelayedWork;
    impl DelayedWork {
        pub fn new(_name: &'static str, _f: fn()) -> Self { DelayedWork }
        pub fn queue(&self, _ms: u64) {}
    }
}

pub mod klog {
    /// Nothing logged: netconsole has nothing to send.
    pub fn read_from(from: u64, _max: usize) -> (alloc::vec::Vec<u8>, u64) { (alloc::vec::Vec::new(), from) }
}

pub mod time {
    pub fn tsc_deadline_ms(_ms: u64) -> u64 { 0 }
    pub fn tsc_passed(_t: u64) -> bool { true }
}

pub mod hw {
    pub fn skipped(_what: &str, _why: &str) {}
}

pub mod pci {
    pub struct Device;
    pub fn find(_vendor: u16, _device: u16) -> Option<Device> { None }
}

/// No disk: `ext2::with` fails (netconsole.conf is never read).
pub mod ext2 {
    pub struct Fs;
    impl Fs {
        pub fn walk(&self, _p: &[alloc::string::String]) -> Result<u32, i64> { Err(2) }
        pub fn read_all(&self, _ino: u32) -> Result<alloc::vec::Vec<u8>, i64> { Err(2) }
    }
    pub fn with<R>(_f: impl FnOnce(&Fs) -> Result<R, i64>) -> Result<R, i64> { Err(2) }
}

pub mod drivers {
    pub mod net {
        /// No real NIC is ever probed (their NetDevice impls are in the net hook): the
        /// net hooks install a fake one.
        macro_rules! no_nic {
            ($t:ident) => {
                pub struct $t { pub irq: u8 }
                impl $t {
                    pub fn probe() -> Option<crate::pci::Device> { None }
                    pub fn init(_d: crate::pci::Device) -> Result<$t, &'static str> { Err("no NIC in the fuzzer") }
                }
            };
        }
        pub mod e1000 { no_nic!(E1000); }
        pub mod igb { no_nic!(Igb); }
    }
}

/// "Physical memory" for the ACPI target: a buffer the target fills, mapped at its
/// own address, so phys_offset() + addr is a pointer into it.
pub mod memory {
    use core::sync::atomic::{AtomicU64, Ordering};
    static BASE: AtomicU64 = AtomicU64::new(0);
    static LEN: AtomicU64 = AtomicU64::new(0);
    pub fn set_phys(mem: &[u8]) {
        BASE.store(mem.as_ptr() as u64, Ordering::Relaxed);
        LEN.store(mem.len() as u64, Ordering::Relaxed);
    }
    pub fn phys_offset() -> u64 { BASE.load(Ordering::Relaxed) }
    /// The kernel's arithmetic (src/memory.rs phys_range_mapped), with "mapped" meaning
    /// inside the buffer.
    pub fn phys_range_mapped(addr: u64, len: u64) -> bool {
        let Some(end) = addr.checked_add(len.max(1) - 1) else { return false };
        let last = end & !0xFFF;
        let _ = last;
        end < LEN.load(Ordering::Relaxed)
    }
}

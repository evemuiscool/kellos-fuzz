//! Copies the real kernel sources the fuzz targets test into OUT_DIR/k/, with only
//! mechanical changes, so every target exercises the kernel's own code:
//!   - `#[test_case]` items are compiled out (custom test framework, kernel-only)
//!   - private `mod x;` declarations become `pub mod x;` (so targets can reach them)
//!   - shim/hooks/<path with / -> __>.rs is appended to a file, if present: fuzz entry
//!     points that live *inside* the kernel module and so can see its private items
//! shim/ext2_mod.rs stands in for src/ext2/mod.rs (the real one needs the whole VFS).
//!
//! Kernel source: $RUST_OS_SRC, else ../../rust-os/src next to this crate.
use std::{env, fs, path::{Path, PathBuf}};

const FILES: &[&str] = &[
    "elf.rs",
    "net/mod.rs", "net/dhcp.rs", "net/tcp.rs",
    "ext2/extents.rs", "ext2/journal.rs", "ext2/inline.rs", "ext2/crc32c.rs",
    "acpi.rs",
    "drivers/usb/hid.rs",
];

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let src = env::var("RUST_OS_SRC").map(PathBuf::from)
        .unwrap_or_else(|_| manifest.join("../../rust-os/src"));
    let src = src.canonicalize().unwrap_or_else(|_| panic!("kernel source not found at {}", src.display()));
    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("k");
    println!("cargo:rerun-if-env-changed=RUST_OS_SRC");
    println!("cargo:rerun-if-changed=shim");

    for f in FILES {
        let p = src.join(f);
        println!("cargo:rerun-if-changed={}", p.display());
        let mut text = fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        text = text.replace("#[test_case]", "#[cfg(any())]");
        text = text.lines().map(|l| match l.strip_prefix("mod ") {
            Some(rest) if rest.ends_with(';') => format!("pub mod {rest}"),
            _ => l.to_string(),
        }).collect::<Vec<_>>().join("\n");
        let hook = manifest.join("shim/hooks").join(format!("{}", f.replace('/', "__")));
        if hook.exists() {
            text.push_str("\n\n// ---- appended by fuzz/build.rs from ");
            text.push_str(&hook.display().to_string());
            text.push_str(" ----\n");
            text.push_str(&fs::read_to_string(&hook).unwrap());
        }
        write(&out.join(f), &text);
    }
    write(&out.join("ext2/mod.rs"), &fs::read_to_string(manifest.join("shim/ext2_mod.rs")).unwrap());

    // The kernel's errno table, verbatim.
    let sys = fs::read_to_string(src.join("syscall.rs")).unwrap();
    let start = sys.find("pub mod errno {").expect("errno module in syscall.rs");
    let end = start + sys[start..].find("\n}").unwrap() + 2;
    write(&out.join("errno.rs"), &sys[start..end]);
    println!("cargo:rerun-if-changed={}", src.join("syscall.rs").display());

    // One include file per top-level module: `include!(concat!(env!("OUT_DIR"), "/mod_net.rs"))`.
    for (name, file) in [("elf", "elf.rs"), ("net", "net/mod.rs"), ("ext2", "ext2/mod.rs"), ("acpi", "acpi.rs")] {
        write(&out.parent().unwrap().join(format!("mod_{name}.rs")),
            &format!("#[path = {:?}]\n#[allow(dead_code, unused_imports, unused_variables)]\npub mod {name};\n", out.join(file)));
    }
    write(&out.parent().unwrap().join("mod_drivers.rs"), &format!(
        "#[allow(dead_code, unused_imports)]\npub mod drivers {{\n    pub use crate::kshim::drivers::*;\n    pub mod usb {{\n        #[path = {:?}]\n        pub mod hid;\n    }}\n}}\n",
        out.join("drivers/usb/hid.rs")));
}

fn write(p: &Path, s: &str) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    if fs::read_to_string(p).ok().as_deref() != Some(s) { fs::write(p, s).unwrap(); }
}

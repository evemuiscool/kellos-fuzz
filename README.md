# kellos-fuzz

Fuzzing for the [Kellos](https://github.com/evemuiscool/kellos) kernel.

- `trinity.sh`: [Trinity](https://github.com/kernelslacker/trinity) syscall fuzzing
  inside Kellos in QEMU. Hangs get register dumps and stack-scan backtraces
  (`tools/stackscan.py`), crashes are deduplicated into `fuzz/bugs/`.
- `syzkaller/`: [syzkaller](https://github.com/google/syzkaller), coverage-guided
  (Kellos has Linux's kcov): `kellos.patch` adds a `kellos` VM type that understands its
  panics, `setup.sh` and `run.sh` do the rest.
- `fuzz.sh`: cargo-fuzz targets that build parts of the kernel on the host
  (ACPI, ELF loader, ext4 extents/inline data, jbd2, DHCP, TCP, network stack, USB HID).
- `fuzz/bugs/BUGS.md`: what was found and what is fixed.

Expects a Kellos checkout next to this one (`../kellos`, or set `KELLOS=/path`).

```sh
# Trinity: Kellos's tools/install-trinity.sh first, then
./trinity.sh -t 1h -j 1        # fuzz for an hour, one QEMU
./trinity.sh one SEED          # replay a run
./trinity.sh recheck           # re-run every saved bug
./trinity.sh report | stop

# syzkaller (needs KVM and go)
syzkaller/setup.sh             # once
syzkaller/run.sh               # build and fuzz; dashboard on 127.0.0.1:56741

# cargo-fuzz (nightly, cargo install cargo-fuzz)
./fuzz.sh                      # every target in parallel
```

## License

GPL-2.0-only, like Kellos.

#!/usr/bin/env python3
"""Deduplicate fuzzer findings into bugs/.

  triage.py triage     every new file in artifacts/<target>/ is re-run, fingerprinted
                       (panic site + message, or sanitizer/timeout/OOM + top kernel
                       frame) and filed under bugs/<target>/<id>/ (the smallest input
                       is kept, minimized). Processed artifacts are deleted: duplicates.
  triage.py recheck    re-run every saved bug against the current build: open / FIXED /
                       changed (crashes somewhere else now).
  triage.py report     rewrite bugs/BUGS.md.
"""
import hashlib, json, os, re, shutil, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "target/x86_64-unknown-linux-gnu/release")
ART = os.path.join(HERE, "artifacts")
BUGS = os.path.join(HERE, "bugs")
NOW = lambda: time.strftime("%Y-%m-%d %H:%M:%S")


def norm_path(p):
    p = re.sub(r".*/out/k/", "src/", p)           # kernel files copied by build.rs
    p = re.sub(r".*/rust-os/src/", "src/", p)
    p = re.sub(r".*/fuzz/(shim|fuzz_targets)/", r"fuzz/\1/", p)
    return re.sub(r":(\d+):\d+$", r":\1", p)      # drop the column


def run(target, path, timeout=60):
    """Run one input; returns (kind, location, message, full output) or None if clean."""
    try:
        r = subprocess.run([os.path.join(BIN, target), "-timeout=10", "-rss_limit_mb=2048", path],
                           capture_output=True, text=True, errors="replace", timeout=timeout,
                           env={**os.environ, "RUST_BACKTRACE": "1"})
        out, code = r.stdout + r.stderr, r.returncode
    except subprocess.TimeoutExpired as e:
        return ("hang", "?", "did not finish in %ds" % timeout, str(e))
    m = re.search(r"panicked at ([^\n]+?):\n(.*)", out)
    if m:
        msg = m.group(2).strip()
        return ("panic", norm_path(m.group(1)), msg, out)
    top = next((norm_path(f) for f in re.findall(r" in \S+ (\S+/(?:out/k|rust-os/src|fuzz_targets)/\S+:\d+:\d+)", out)), "?")
    for kind, pat in (("timeout", r"ERROR: libFuzzer: timeout"), ("oom", r"ERROR: libFuzzer: out-of-memory"),
                      ("leak", r"ERROR: LeakSanitizer"), ("stack-overflow", r"stack-overflow|stack overflow"),
                      ("asan", r"SUMMARY: AddressSanitizer: (\S+)"), ("deadly-signal", r"ERROR: libFuzzer: deadly signal")):
        m = re.search(pat, out)
        if m:
            return (kind, top, m.group(1) if m.groups() else kind, out)
    if code != 0:
        return ("exit", top, "exit code %d" % code, out)
    return None


def fingerprint(target, kind, loc, msg):
    # Numbers in messages vary per input ("index 40 out of range for length 36").
    m = re.sub(r"0x[0-9a-fA-F]+|\d+", "N", msg)
    return hashlib.sha1(f"{target}|{kind}|{loc}|{m}".encode()).hexdigest()[:10]


def load(d):
    with open(os.path.join(d, "info.json")) as f:
        return json.load(f)


def save(d, info):
    with open(os.path.join(d, "info.json"), "w") as f:
        json.dump(info, f, indent=1)


def minimize(target, src, dst):
    subprocess.run([os.path.join(BIN, target), "-minimize_crash=1", "-max_total_time=30", "-timeout=10",
                    "-exact_artifact_path=" + dst, src], capture_output=True, timeout=120)
    return os.path.exists(dst) and os.path.getsize(dst) <= os.path.getsize(src)


def triage():
    new = 0
    for target in sorted(os.listdir(ART)) if os.path.isdir(ART) else []:
        adir = os.path.join(ART, target)
        if not os.path.isfile(os.path.join(BIN, target)):
            continue
        for name in sorted(os.listdir(adir)):
            path = os.path.join(adir, name)
            if not os.path.isfile(path) or name.startswith("slow-unit-"):
                continue
            res = run(target, path)
            if res is None:
                # Didn't reproduce on this build: fixed since, or flaky. Keep one sample.
                res = ("no-repro", "?", "no longer reproduces on the current build", "")
            kind, loc, msg, out = res
            bid = fingerprint(target, kind, loc, msg)
            bdir = os.path.join(BUGS, target, bid)
            if os.path.isdir(bdir):
                info = load(bdir)
                info["hits"] += 1
                info["last_seen"] = NOW()
                if os.path.getsize(path) < os.path.getsize(os.path.join(bdir, "repro")):
                    shutil.copy(path, os.path.join(bdir, "repro"))
            else:
                os.makedirs(bdir)
                shutil.copy(path, os.path.join(bdir, "repro"))
                with open(os.path.join(bdir, "output.txt"), "w") as f:
                    f.write(out)
                info = {"id": bid, "target": target, "kind": kind, "location": loc, "message": msg,
                        "status": "no-repro" if kind == "no-repro" else "open",
                        "first_seen": NOW(), "last_seen": NOW(), "hits": 1}
                new += 1
                print(f"NEW BUG {target}/{bid}: {kind} at {loc}: {msg}")
                if kind not in ("no-repro", "hang"):
                    mini = os.path.join(bdir, "repro.min")
                    if minimize(target, path, mini):
                        info["minimized"] = True
            save(bdir, info)
            os.remove(path)
    report()
    return new


def recheck():
    for target in sorted(os.listdir(BUGS)) if os.path.isdir(BUGS) else []:
        tdir = os.path.join(BUGS, target)
        if not os.path.isdir(tdir) or target == "trinity":   # ../trinity.sh recheck
            continue
        for bid in sorted(os.listdir(tdir)):
            bdir = os.path.join(tdir, bid)
            info = load(bdir)
            if info["kind"] == "no-repro":
                continue
            res = run(target, os.path.join(bdir, "repro"))
            if res is None:
                status = "FIXED"
            elif fingerprint(target, *res[:3]) == bid:
                status = "open"
            else:
                status = f"changed: now {res[0]} at {res[1]}: {res[2]}"
            if status != info["status"]:
                print(f"{target}/{bid}: {info['status']} -> {status}")
                info["status"] = status
                info["checked"] = NOW()
                save(bdir, info)
    report()


def report():
    rows = []
    for target in sorted(os.listdir(BUGS)) if os.path.isdir(BUGS) else []:
        tdir = os.path.join(BUGS, target)
        if os.path.isdir(tdir):
            rows += [load(os.path.join(tdir, b)) for b in sorted(os.listdir(tdir))]
    order = lambda i: (0 if i["status"] == "open" else 1 if i["status"].startswith("changed") else 2, i["target"])
    rows.sort(key=order)
    opened = sum(1 for i in rows if i["status"] == "open")
    lines = [f"# Fuzzing findings ({opened} open, {len(rows)} total)", "",
             f"Updated {NOW()}. One row per distinct bug; `hits` counts the crashing inputs that",
             "were folded into it. Reproduce: `cargo +nightly fuzz run <target> bugs/<target>/<id>/repro`",
             "(`repro.min` is the minimized input). After fixing: `./fuzz.sh recheck`.",
             "Trinity rows (target `trinity`, ../trinity.sh): `bugs/trinity/<id>/` holds the seed, the",
             "Trinity arguments, the serial log and, once minimised, `repro.c` (a regression test in",
             "rust-os/tests); `./trinity.sh one <seed>` replays it, `./trinity.sh recheck` re-runs them all.", "",
             "| status | target | id | kind | location | message | hits | first seen |",
             "|---|---|---|---|---|---|---|---|"]
    for i in rows:
        msg = i["message"].replace("|", "\\|")[:120]
        lines.append(f"| {i['status']} | {i['target']} | {i['id']} | {i['kind']} | `{i['location']}` | {msg} | {i['hits']} | {i['first_seen']} |")
    os.makedirs(BUGS, exist_ok=True)
    with open(os.path.join(BUGS, "BUGS.md"), "w") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "triage"
    {"triage": triage, "recheck": recheck, "report": report}[cmd]()

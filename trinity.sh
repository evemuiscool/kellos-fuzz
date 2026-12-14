#!/usr/bin/env bash
# Fuzz the rust-os kernel's syscall layer with Trinity running inside rust-os (QEMU).
#
#   ./trinity.sh [options]           loop over seeds until the time is up
#       -t 1h          total time (s/m/h suffixes; default 1h)
#       -j 1           QEMUs in parallel (default 1)
#       -g vm,vfs      Trinity syscall groups: Trinity takes one, so each seed gets one of
#                      these in turn (seed mod count), or
#       -c mmap,brk    Trinity syscall names (-c)            (default: every syscall)
#       -n 20000       syscalls per run (Trinity -N; default 20000)
#       -r 300         seconds per run before the guest stops Trinity (default 300)
#       -s 1           first seed (default: random); seeds count up from it
#       -C 4           Trinity children (default 4)
#       -x name,...    extra syscalls to exclude
#       --hang 120     seconds without a guest heartbeat that count as a hang (default 120)
#       --strace 1|2   run Trinity under rust-os's strace (1: failing calls, 2: every call)
#   ./trinity.sh one SEED [options]  one run in the foreground (serial log on stdout too)
#   ./trinity.sh recheck             re-run every saved trinity bug's seed: open / FIXED
#   ./trinity.sh report              rewrite fuzz/bugs/BUGS.md
#   ./trinity.sh stop                stop a loop running in the background (and its QEMUs)
#
# How: the kernel (../rust-os, `cargo build`) boots with a copy of ../rust-os/disk.img
# (trinity/base.img, made once, with Trinity from tools/install-trinity.sh, the GUI
# autostart removed and a profile.d hook added) attached snapshot=on, so the guest never
# changes it. The hook fetches its run config (seed + Trinity arguments) from the host over
# QEMU's guestfwd (10.0.2.100:80), runs Trinity in /disk/trinity, prints /proc/meminfo
# before and after, and powers off. The host watches the serial log for "KERNEL PANIC",
# for silence (a hang), for a large memory loss after Trinity has exited (a leak), and for
# runs that never finish. Every finding is saved under fuzz/bugs/trinity/<id>/ (info.json,
# seed, args, serial.log), deduplicated by kind + panic site/message, and listed in
# fuzz/bugs/BUGS.md together with the cargo-fuzz findings.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
OS=${KELLOS:-${RUST_OS:-$( [ -d "$HERE/../kellos" ] && echo "$HERE/../kellos" || echo "$HERE/../rust-os")}}
OS=$(cd "$OS" && pwd)
W=$HERE/trinity                     # work dir: base image, per-run dirs, logs
BUGS=$HERE/fuzz/bugs
mkdir -p "$W/runs" "$BUGS"

DURATION=1h JOBS=3 SEED= NSYS=20000 RUNTIME=300 CHILDREN=4 HANG=120 MEM=2G SMP=4
SEL=() GROUPS_=() EXCL=reboot,kexec_load,kexec_file_load,init_module,finit_module,delete_module,swapoff,swapon,umount,oldumount,pivot_root,chroot,fchroot
CMD=loop ONE_SEED= GUEST_ENV=
while (( $# )); do
    case "$1" in
        one) CMD=one; ONE_SEED=$2; shift 2 ;;
        recheck|report|stop) CMD=$1; shift ;;
        -t) DURATION=$2; shift 2 ;;
        -j) JOBS=$2; shift 2 ;;
        -g) IFS=, read -ra GROUPS_ <<< "$2"; shift 2 ;;
        -c) SEL+=(-c "$2"); shift 2 ;;
        -n) NSYS=$2; shift 2 ;;
        -r) RUNTIME=$2; shift 2 ;;
        -s) SEED=$2; shift 2 ;;
        -C) CHILDREN=$2; shift 2 ;;
        -x) EXCL="$EXCL,$2"; shift 2 ;;
        --hang) HANG=$2; shift 2 ;;
        --strace) GUEST_ENV="RUSTOS_STRACE=$2"; shift 2 ;;
        -h|--help) sed -n '2,32p' "$0"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 1 ;;
    esac
done
secs() { local v=${1%[smh]}; case "$1" in *h) echo $((v*3600));; *m) echo $((v*60));; *) echo "$v";; esac; }
now() { date '+%Y-%m-%d %H:%M:%S'; }

# ---- kernel + boot image ----
KERNEL=$OS/target/x86_64-kellos/debug/kellos
[ -f "$OS/x86_64-kellos.json" ] || KERNEL=$OS/target/x86_64-rust_os/debug/rust-os   # before the rename
BOOTIMG=$W/boot-uefi.img
IB=$OS/target/image-builder/release/image-builder
build() {
    ( cd "$OS" && cargo build -q 2>&1 | grep -E '^(error|warning: unused)' -A5; exit "${PIPESTATUS[0]}" ) \
        || { echo "kernel build failed" >&2; exit 1; }
    ( cd / && cargo +nightly build -q --release --manifest-path "$OS/tools/image-builder/Cargo.toml" \
        --target-dir "$OS/target/image-builder" ) || { echo "image-builder build failed" >&2; exit 1; }
    "$IB" "$KERNEL" --uefi "$BOOTIMG" --quiet >/dev/null
    KREV=$(cd "$OS" && git rev-parse --short HEAD)$(cd "$OS" && git diff --quiet HEAD -- src csrc || echo "+dirty")
    # The ELF this boot image holds: cargo rebuilds $KERNEL behind our back (cargo test),
    # so symbolise against a copy, one per build, kept for the bugs that cite it.
    mkdir -p "$W/kernels"
    ELF=$W/kernels/$(sha1sum "$KERNEL" | cut -c1-12).elf
    [ -f "$ELF" ] || cp "$KERNEL" "$ELF"
}

# ---- the fuzz disk: a copy of disk.img with Trinity and the hook ----
BASE=$W/base.img
HOOK='# rust-os Trinity harness (~/rust-os-fuzz/trinity.sh): run Trinity once per boot, then power off.
if [ ! -e /tmp/.trinity-started ]; then
    : > /tmp/.trinity-started
    i=0
    until wget -q -O /tmp/trinity.cfg http://10.0.2.100/ 2>/dev/null && [ -s /tmp/trinity.cfg ]; do
        i=$((i + 1)); [ $i -ge 30 ] && { echo "@@ no-config"; poweroff -f; }; sleep 1
    done
    . /tmp/trinity.cfg
    # Memory, caches dropped first (rust-os has /proc/sys/vm/drop_caches since the Trinity
    # work), so what is left is what something holds.
    mi() { sync; echo 3 > /proc/sys/vm/drop_caches 2>/dev/null; grep -E "^(MemFree|Cached|HeapTotal|HeapFree):" /proc/meminfo | tr -s " " | tr "\n" " "; }
    # Heartbeat: proves the kernel still schedules and runs programs while Trinity is quiet.
    ( while sleep 10; do echo "@@ hb $(cut -d" " -f1 /proc/uptime) procs $(ls -d /proc/[0-9]* | wc -l)"; done ) &
    hb=$!
    echo "@@ seed $TRINITY_SEED"
    echo "@@ mem-before $(mi)"
    mkdir -p /disk/trinity/run && cd /disk/trinity/run
    echo "@@ trinity-start"
    env $TRINITY_ENV /disk/bin/trinity $TRINITY_ARGS < /dev/null &
    tp=$!
    ( sleep "$TRINITY_RUNTIME"; echo "@@ runtime-up"; kill -INT $tp; sleep 20; kill -KILL $tp ) &
    wp=$!
    wait $tp
    echo "@@ trinity-exit $?"
    kill $wp 2>/dev/null
    cd /
    sleep 3
    left=$(pidof trinity)
    if [ -n "$left" ]; then
        echo "@@ leftover $left"; ps; kill -KILL $left; sleep 5
        left=$(pidof trinity)
        # The host sees "@@ unkillable", scans every CPU stack and sends an NMI (task
        # dump) while we wait here, then "@@ unkillable-later" says whether it ever died.
        [ -n "$left" ] && { echo "@@ unkillable $left"; ps; for p in $left; do echo "== $p"; cat /proc/$p/status /proc/$p/stat /proc/$p/wchan 2>&1; echo; done; sleep 40; echo "@@ unkillable-later $(pidof trinity)"; }
    fi
    rm -rf /disk/trinity/run /tmp/trinity* 2>/dev/null
    sleep 2
    echo "@@ procs $(ls -d /proc/[0-9]* | wc -l)"
    echo "@@ mem-after $(mi)"
    kill $hb
    echo "@@ done"
    poweroff -f
fi
'
make_base() {
    export PATH="$PATH:/sbin:/usr/sbin"
    if [ ! -f "$BASE" ] || [ "$OS/disk.img" -nt "$BASE" ]; then
        echo "making $BASE from $OS/disk.img"
        cp --sparse=always "$OS/disk.img" "$BASE.tmp"
        debugfs -w -R "rm etc/profile.d/gui.sh" "$BASE.tmp" >/dev/null 2>&1
        mv "$BASE.tmp" "$BASE"
        rm -f "$W/hook.sh"
    fi
    # Trinity (rebuilt and reinstalled when its source changed) and the hook (when it changed).
    if [ "$OS/third_party/trinity-src/trinity" -nt "$W/trinity.installed" ] || ! [ -f "$W/trinity.installed" ]; then
        "$OS/tools/install-trinity.sh" "$BASE" || exit 1
        touch "$W/trinity.installed"
    fi
    if [ "$(cat "$W/hook.sh" 2>/dev/null)" != "$HOOK" ]; then
        printf '%s' "$HOOK" > "$W/hook.sh"
        debugfs -w -f - "$BASE" >/dev/null 2>&1 <<CMDS
rm etc/profile.d/zz-trinity.sh
write $W/hook.sh etc/profile.d/zz-trinity.sh
sif etc/profile.d/zz-trinity.sh mode 0100644
CMDS
        e2fsck -fn "$BASE" >/dev/null 2>&1 || { echo "fsck failed on $BASE" >&2; exit 1; }
    fi
}

# ---- one run: boot, fuzz, classify ----
# run_one SEED DIR -> writes DIR/{serial.log,cfg,result}; result = "ok" or "kind|location|message"
run_one() {
    local seed=$1 dir=$2
    mkdir -p "$dir"
    local sel=("${SEL[@]}")
    (( ${#GROUPS_[@]} )) && sel+=(-g "${GROUPS_[seed % ${#GROUPS_[@]}]}")
    local targs="--dangerous --clowntown --hermetic --no-cgroup --no-startup-isolation -s $seed -N $NSYS -C $CHILDREN -x $EXCL ${sel[*]}"
    # The guest stops Trinity itself after RUNTIME seconds; the host gives boot + shutdown
    # time on top before it calls the whole run a hang.
    {
        printf 'HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\n'
        printf 'TRINITY_SEED=%s\nTRINITY_RUNTIME=%s\nTRINITY_ARGS="%s"\nTRINITY_ENV="%s"\n' "$seed" "$RUNTIME" "$targs" "$GUEST_ENV"
    } > "$dir/cfg"
    echo "$targs" > "$dir/args"
    echo "$seed" > "$dir/seed"
    cp /usr/share/OVMF/OVMF_VARS_4M.fd "$dir/vars.fd"
    local log=$dir/serial.log
    : > "$log"
    qemu-system-x86_64 -machine q35 -m "$MEM" -smp "$SMP" -no-reboot -display none \
        -monitor "unix:$dir/mon.sock,server=on,wait=off" \
        -serial "file:$log" \
        -drive "if=pflash,format=raw,unit=0,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd" \
        -drive "if=pflash,format=raw,unit=1,file=$dir/vars.fd" \
        -drive "format=raw,file=$BOOTIMG,if=ide,index=0,snapshot=on" \
        -drive "format=raw,file=$BASE,if=ide,index=1,snapshot=on" \
        -netdev "user,id=net0,guestfwd=tcp:10.0.2.100:80-cmd:cat $dir/cfg" -device e1000,netdev=net0 \
        > "$dir/qemu.out" 2>&1 &
    local qpid=$! start=$SECONDS last_size=0 last_change=$SECONDS verdict= unk=
    local limit=$((RUNTIME + 180))
    while kill -0 $qpid 2>/dev/null; do
        sleep 2
        # Alive = a new "@@" line (the guest's 10 s heartbeat, or harness progress).
        local size; size=$(grep -ac '^@@ ' "$log")
        (( size != last_size )) && { last_size=$size; last_change=$SECONDS; }
        if grep -aq 'KERNEL PANIC' "$log"; then sleep 2; verdict=panic; break; fi
        if [ -z "$unk" ] && grep -aq '^@@ unkillable ' "$log"; then unk=1; sleep 3; hang_report "$dir"; last_change=$SECONDS; fi
        if (( SECONDS - last_change > HANG )); then verdict=hang; break; fi
        if (( SECONDS - start > limit )); then verdict=timeout; break; fi
    done
    if [ "$verdict" = hang ] || [ "$verdict" = timeout ]; then hang_report "$dir"; fi
    kill $qpid 2>/dev/null; wait $qpid 2>/dev/null
    rm -f "$dir/vars.fd" "$dir/mon.sock"
    classify "$dir" "$verdict" > "$dir/result"
}

# A hung guest: every CPU's registers (RIP resolved against the kernel) from the QEMU
# monitor, then an NMI, whose handler dumps every task and where it sleeps to serial.
hang_report() {
    local dir=$1 m=$1/mon.sock port=$((20000 + RANDOM % 20000))
    : > "$dir/regs.txt"
    for _ in 1 2 3; do   # three samples: a livelock shows the same places every time
        { echo "info registers -a"; sleep 1; } | socat - "unix-connect:$m" 2>/dev/null | tr -d '\r' >> "$dir/regs.txt"
    done
    # Every CPU's stack, scanned for return addresses (tools/stackscan.py), twice.
    { echo "gdbserver tcp:127.0.0.1:$port"; sleep 1; } | socat - "unix-connect:$m" >/dev/null 2>&1
    for i in 1 2; do
        echo "== stack scan $i" >> "$dir/stacks.txt"
        timeout 60 python3 "$HERE/tools/stackscan.py" "127.0.0.1:$port" "$ELF" >> "$dir/stacks.txt" 2>&1
        sleep 2
    done
    # Then an NMI: the kernel's handler lists every task and where it sleeps.
    { echo nmi; sleep 3; } | socat - "unix-connect:$m" >/dev/null 2>&1
    sleep 2
    { echo "== stack scans (tools/stackscan.py)"; cat "$dir/stacks.txt"; } >> "$dir/serial.log"
}

# Where a hang is: per CPU, the system call it is in (the first sys_* frame of the stack
# scan) or else its first frame that isn't lock/alloc/core plumbing; the most common one
# across CPUs and scans. Hangs are fingerprinted by it.
hang_site() {
    awk '
        function flush() { if (cpu) print (sys != "" ? sys : first) }
        /^cpu / { flush(); cpu = 1; sys = ""; first = ""; next }
        /^  / {
            f = $1; sub(/::<.*/, "", f); sub(/^</, "", f); sub(/>.*/, "", f)
            if (f ~ /^(core|alloc)::/ || f ~ /^rust_os::(sync|memory::with|process::with_)/ || f ~ /^(drop|write_bytes|\?\?)/) next
            if (first == "") first = f
            if (sys == "" && f ~ /::sys_[a-z0-9_]+$/) sys = f
        }
        END { flush() }' "$1/stacks.txt" 2>/dev/null | grep -v '^$' | sort | uniq -c | sort -rn | awk 'NR==1 { print $2 }'
}

# classify DIR VERDICT -> "ok" | "kind|location|message"
classify() {
    local dir=$1 verdict=$2 log=$1/serial.log
    if [ "$verdict" = panic ] || grep -aq 'KERNEL PANIC' "$log"; then
        # KERNEL PANIC: panicked at src/foo.rs:12:5:\nmessage
        local line loc msg
        line=$(grep -a -m1 -A1 'KERNEL PANIC' "$log" | tr -d '\r')
        loc=$(sed -n 's/.*panicked at \([^ ]*\):[0-9]*:$/\1/p; s/.*panicked at \([^ ]*:[0-9]*\):[0-9]*:.*/\1/p' <<< "$line" | head -1)
        msg=$(sed -n 2p <<< "$line")
        [ -z "$msg" ] && msg=$(head -1 <<< "$line" | sed 's/.*KERNEL PANIC: //')
        echo "panic|${loc:-?}|${msg:0:200}"
        return
    fi
    local last; last=$(grep -a '^@@ ' "$log" | tail -1 | tr -d '\r')
    local site; site=$(hang_site "$dir")
    case "$verdict" in
        hang)    echo "hang|${site:-?}|no heartbeat for ${HANG}s (last: ${last:-before the harness started})"; return ;;
        timeout) echo "hang|${site:-?}|run did not finish (last: ${last:-before the harness started})"; return ;;
    esac
    grep -aq '^@@ no-config' "$log" && { echo "harness|?|guest could not fetch its config"; return; }
    if grep -aq '^@@ unkillable' "$log"; then echo "hang|unkillable|trinity processes survived SIGKILL"; return; fi
    grep -aq '^@@ done' "$log" || { echo "harness|?|guest powered off early (last: ${last:-none})"; return; }
    # Leak: memory the kernel did not get back once every Trinity process had exited.
    local b a; b=$(grep -a '^@@ mem-before' "$log" | tr -d '\r'); a=$(grep -a '^@@ mem-after' "$log" | tr -d '\r')
    field() { sed -n "s/.*$1: \([0-9]*\) kB.*/\1/p" <<< "$2"; }
    local fb cb tb hb fa ca ta ha
    fb=$(field MemFree "$b"); cb=$(field Cached "$b"); tb=$(field HeapTotal "$b"); hb=$(field HeapFree "$b")
    fa=$(field MemFree "$a"); ca=$(field Cached "$a"); ta=$(field HeapTotal "$a"); ha=$(field HeapFree "$a")
    if [ -n "$fb" ] && [ -n "$fa" ] && [ -n "$tb" ] && [ -n "$ta" ]; then
        # Heap in use, and frames: free + page cache, plus what the heap grew by (it grows
        # out of free frames).
        local hlost=$(( (ta - ha) - (tb - hb) )) lost=$(( (fb + cb) - (fa + ca) - (ta - tb) ))
        echo "mem: lost ${lost} kB of free+cached frames, ${hlost} kB of heap" > "$dir/mem"
        (( lost > 65536 )) && { echo "leak|frames|${lost} kB of free+cached memory not returned after Trinity exited"; return; }
        (( hlost > 8192 )) && { echo "leak|heap|${hlost} kB of kernel heap not returned after Trinity exited"; return; }
    fi
    local procs; procs=$(sed -n 's/^@@ procs \([0-9]*\).*/\1/p' "$log" | tr -d '\r')
    echo ok
}

fingerprint() { # kind loc msg
    local m; m=$(sed -E 's/0x[0-9a-fA-F]+|[0-9]+/N/g' <<< "$3")
    [ "$1" = hang ] && m=hang   # hangs: one bucket per stack site
    printf 'trinity|%s|%s|%s' "$1" "$2" "$m" | sha1sum | cut -c1-10
}

# file DIR: record a finding under fuzz/bugs/trinity/<id>/
file_bug() {
    local dir=$1 res kind loc msg id b
    res=$(cat "$dir/result"); IFS='|' read -r kind loc msg <<< "$res"
    id=$(fingerprint "$kind" "$loc" "$msg")
    b=$BUGS/trinity/$id
    if [ -d "$b" ]; then
        python3 - "$b/info.json" "$(now)" <<'PY'
import json, sys
p, t = sys.argv[1], sys.argv[2]
i = json.load(open(p)); i["hits"] += 1; i["last_seen"] = t
if i["status"] == "FIXED": i["status"] = "open"
json.dump(i, open(p, "w"), indent=1)
PY
        mkdir -p "$b/more"; echo "$(cat "$dir/seed") $(cat "$dir/args")" >> "$b/more/seeds"
    else
        mkdir -p "$b"
        cp "$dir/serial.log" "$dir/args" "$dir/seed" "$b/"
        echo "$KREV" > "$b/kernel"
        python3 - "$b/info.json" "$id" "$kind" "$loc" "$msg" "$(now)" <<'PY'
import json, sys
p, id, kind, loc, msg, t = sys.argv[1:]
json.dump({"id": id, "target": "trinity", "kind": kind, "location": loc, "message": msg, "status": "open",
           "first_seen": t, "last_seen": t, "hits": 1, "minimized": False}, open(p, "w"), indent=1)
PY
        echo "NEW BUG $id: $kind at $loc: $msg (seed $(cat "$dir/seed"))"
    fi
    python3 "$HERE/fuzz/triage.py" report
}

case "$CMD" in
report) python3 "$HERE/fuzz/triage.py" report; exit 0 ;;
stop)
    # The loop, every descendant (workers, their QEMUs and sleeps) and its process group;
    # then any QEMU still running one of our runs (a worker that outlived its loop).
    pid=$(cat "$W/loop.pid" 2>/dev/null)
    tree() { local c; for c in $(pgrep -P "$1"); do echo "$c"; tree "$c"; done; }
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        all="$pid $(tree "$pid")"
        pg=$(ps -o pgid= -p "$pid" | tr -d ' ')
        kill -STOP $all 2>/dev/null   # no new workers while we kill
        kill -KILL $all 2>/dev/null
        [ -n "$pg" ] && [ "$pg" != "$(ps -o pgid= -p $$ | tr -d ' ')" ] && kill -KILL -- "-$pg" 2>/dev/null
        echo "stopped $pid and $(wc -w <<< "$all") processes"
    else
        echo "no loop running"
    fi
    pkill -KILL -f "qemu-system-x86_64 .*$W/runs/" && echo "killed leftover QEMUs"
    rm -f "$W/loop.pid"; exit 0 ;;
recheck)
    build; make_base
    for b in "$BUGS"/trinity/*/; do
        [ -f "$b/info.json" ] || continue
        id=$(basename "$b"); seed=$(cat "$b/seed")
        # Re-run with the same Trinity arguments.
        read -ra a < "$b/args"
        SEL=(); GROUPS_=(); NSYS=20000
        for ((k = 0; k < ${#a[@]}; k++)); do
            case "${a[k]}" in -g|-c) SEL+=("${a[k]}" "${a[k+1]}") ;; -N) NSYS=${a[k+1]} ;; -C) CHILDREN=${a[k+1]} ;; esac
        done
        d=$W/runs/recheck-$id; rm -rf "$d"
        run_one "$seed" "$d"
        res=$(cat "$d/result"); IFS='|' read -r kind loc msg <<< "$res"
        if [ "$res" = ok ]; then st=FIXED; elif [ "$(fingerprint "$kind" "$loc" "$msg")" = "$id" ]; then st=open; else st="changed: now $kind at $loc: $msg"; fi
        echo "trinity/$id: $st"
        python3 - "$b/info.json" "$st" "$(now)" <<'PY'
import json, sys
p, st, t = sys.argv[1:]
i = json.load(open(p)); i["status"] = st; i["checked"] = t
json.dump(i, open(p, "w"), indent=1)
PY
    done
    python3 "$HERE/fuzz/triage.py" report; exit 0 ;;
one)
    build; make_base
    d=$W/runs/one-$ONE_SEED; rm -rf "$d"
    tail -F --pid=$$ "$d/serial.log" 2>/dev/null & tp=$!
    run_one "$ONE_SEED" "$d"
    kill $tp 2>/dev/null
    echo; echo "result: $(cat "$d/result") (log: $d/serial.log)"
    [ "$(cat "$d/result")" = ok ] || file_bug "$d"
    exit 0 ;;
esac

# ---- the loop ----
build; make_base
echo $$ > "$W/loop.pid"
trap 'jobs -p | xargs -r kill 2>/dev/null; pkill -P $$ 2>/dev/null; exit 1' TERM INT
end=$((SECONDS + $(secs "$DURATION")))
[ -n "$SEED" ] || SEED=$(( (RANDOM << 15 | RANDOM) ))
STATS=$W/stats.log
echo "$(now) start: kernel $KREV, $JOBS jobs, ${DURATION}, seeds from $SEED, sel='${SEL[*]}' groups='${GROUPS_[*]}' N=$NSYS runtime=${RUNTIME}s" | tee -a "$STATS"
next=$SEED
declare -A pid_seed=()
worker() {
    local seed=$1 d=$W/runs/$1
    rm -rf "$d"
    run_one "$seed" "$d"
    local res; res=$(cat "$d/result")
    local iters; iters=$(grep -a -o 'iterations' "$d/serial.log" | wc -l)
    echo "$(now) seed $seed: $res $(cat "$d/mem" 2>/dev/null)" >> "$STATS"
    if [ "$res" != ok ]; then
        ( flock 9; file_bug "$d" ) 9>"$W/.lock"
    else
        rm -rf "$d"   # nothing to keep
    fi
}
while (( SECONDS < end )) || (( ${#pid_seed[@]} )); do
    for p in "${!pid_seed[@]}"; do
        kill -0 "$p" 2>/dev/null || { wait "$p"; unset "pid_seed[$p]"; }
    done
    while (( SECONDS < end )) && (( ${#pid_seed[@]} < JOBS )); do
        worker "$next" & pid_seed[$!]=$next
        next=$((next + 1))
    done
    sleep 2
done
runs=$(grep -c 'seed ' "$STATS"); bad=$(grep -v ': ok' "$STATS" | grep -c 'seed ')
rm -f "$W/loop.pid"
echo "$(now) end: seeds $SEED..$((next - 1)); see $STATS and $BUGS/BUGS.md" | tee -a "$STATS"

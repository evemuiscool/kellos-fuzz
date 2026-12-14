#!/usr/bin/env bash
# Fuzz the rust-os kernel: every target in parallel, crashes deduplicated into fuzz/bugs/.
#
#   ./fuzz.sh                      all targets for 1 hour, using every core
#   ./fuzz.sh -t 8h net_stack jbd2 just those, for 8 hours (s/m/h suffixes)
#   ./fuzz.sh -j 8                 limit to 8 cores
#   ./fuzz.sh status               live progress of a run (from another terminal; Ctrl+C to leave)
#   ./fuzz.sh triage               file any new crashes into fuzz/bugs/ (done every minute while running)
#   ./fuzz.sh recheck              re-run every saved bug on the current kernel source: open / FIXED
#   ./fuzz.sh list                 the targets
#
# Bugs: fuzz/bugs/BUGS.md (one row per distinct bug), fuzz/bugs/<target>/<id>/{repro,repro.min,output.txt}.
# Kernel source: ../rust-os/src (override with RUST_OS_SRC=/path/to/src).
set -u
cd "$(dirname "$0")/fuzz"

DURATION=1h
JOBS=()
TARGETS=()
CMD=run

while (( $# )); do
    case "$1" in
        -t) DURATION=$2; shift 2 ;;
        -j) JOBS=$2; shift 2 ;;
        triage|recheck|list|run|status) CMD=$1; shift ;;
        -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
        *) TARGETS+=("$1"); shift ;;
    esac
done

ALL=($(sed -n 's/^name = "\(.*\)"/\1/p' Cargo.toml | grep -v rust-os-fuzz))
(( ${#TARGETS[@]} )) || TARGETS=("${ALL[@]}")

secs() { local v=${1%[smh]}; case "$1" in *h) echo $((v*3600));; *m) echo $((v*60));; *) echo "$v";; esac; }
hms() { printf '%dh%02dm%02ds' $(($1/3600)) $(($1%3600/60)) $(($1%60)); }

build() {
    echo "Building fuzz targets..."
    cargo +nightly fuzz build 2>&1 | grep -E "^(error|warning: unused)" -A5
    (( ${PIPESTATUS[0]} == 0 )) || { echo "build failed"; exit 1; }
}

if [ -t 1 ]; then B=$'\033[1m' R=$'\033[31m' N=$'\033[0m'; else B= R= N=; fi

# The newest log of each target (the current or last run).
latest_log() { ls -t logs/"$1"_2*.log 2>/dev/null | head -1; }

# One progress table, from the libFuzzer fork-mode lines
#   #1186402: cov: 2680 ft: 13514 corp: 1927 exec/s: 2866 oom/timeout/crash: 0/0/0 time: 246s job: 29
progress_table() {
    local t log line
    printf '%s%-13s %10s %9s %7s %8s %7s %16s %8s%s\n' "$B" target execs exec/s cov features corpus oom/tmo/crash status "$N"
    for t in "${TARGETS[@]}"; do
        log=$(latest_log "$t")
        line=$( [ -n "$log" ] && tail -c 20000 "$log" | grep -a '^#[0-9]*: cov:' | tail -1 )
        if [ -z "$line" ]; then
            printf '%-13s %10s\n' "$t" "starting..."
            continue
        fi
        echo "$line" | awk -v t="$t" -v red="$R" -v off="$N" -v alive="$(pgrep -f "release/$t corpus/$t" >/dev/null && echo running || echo stopped)" '
            function h(n) { n += 0; return n >= 1e9 ? sprintf("%.1fG", n/1e9) : n >= 1e6 ? sprintf("%.1fM", n/1e6) : n >= 1e3 ? sprintf("%.1fK", n/1e3) : n }
            { gsub(/[#:]/, "", $1)
              for (i = 2; i < NF; i++) v[$i] = $(i+1)
              crash = v["oom/timeout/crash:"]
              col = (crash ~ /\/[1-9][0-9]*$/) ? red : ""
              printf "%-13s %10s %9s %7s %8s %7s %s%16s%s %8s\n", t, h($1), h(v["exec/s:"]), v["cov:"], v["ft:"], v["corp:"], col, crash, off, alive }'
    done
    if [ -f bugs/BUGS.md ]; then
        local open total
        open=$(grep -c '^| open' bugs/BUGS.md || true)
        total=$(grep -c '^| [^s-]' bugs/BUGS.md || true)
        printf '\nBugs: %s%s open%s (%s distinct ever) -> fuzz/bugs/BUGS.md\n' "$B" "$open" "$N" "$total"
    fi
    if [ -n "${TRIAGE_LOG:-}" ] && [ -s "$TRIAGE_LOG" ]; then
        echo "Recent findings:"
        tail -5 "$TRIAGE_LOG" | sed 's/^/  /'
    fi
}

# Redraw the table in place on a terminal; plain appended snapshots otherwise (e.g. | tee).
LAST_LINES=0
draw() {
    local out header=$1
    out=$( { echo "$header"; progress_table; } )
    if [ -t 1 ]; then
        (( LAST_LINES )) && printf '\033[%dA\033[J' "$LAST_LINES"
        printf '%s\n' "$out"
        LAST_LINES=$(printf '%s\n' "$out" | wc -l)
    else
        printf '%s\n\n' "$out"
    fi
}

case "$CMD" in
    list) printf '%s\n' "${ALL[@]}"; exit 0 ;;
    triage) python3 triage.py triage; cat bugs/BUGS.md; exit 0 ;;
    recheck) build; python3 triage.py recheck; cat bugs/BUGS.md; exit 0 ;;
    status)
        TRIAGE_LOG=$(ls -t logs/triage_*.log 2>/dev/null | head -1)
        while :; do
            draw "$(date +%H:%M:%S)  (refreshing every 5s, Ctrl+C to leave; fuzzing keeps running)"
            [ -t 1 ] || exit 0
            sleep 5
        done ;;
esac

build
T=$(secs "$DURATION")
PER=$(( JOBS / ${#TARGETS[@]} )); (( PER >= 1 )) || PER=1
STAMP=$(date +%Y%m%d_%H%M%S)
mkdir -p logs
TRIAGE_LOG=logs/triage_${STAMP}.log
: > "$TRIAGE_LOG"
echo "======================================"
echo " Fuzzing ${#TARGETS[@]} targets x $PER workers for $DURATION"
echo " ${TARGETS[*]}"
echo " Started $(date); bugs -> fuzz/bugs/BUGS.md"
echo " Logs: fuzz/logs/*_${STAMP}.log"
echo "======================================"

PIDS=()
for t in "${TARGETS[@]}"; do
    mkdir -p "corpus/$t" "artifacts/$t"
    # Disk images and frame sequences need room (libFuzzer's default is 4 KiB).
    case "$t" in jbd2|ext4_extents) MAXLEN=262144 ;; net_stack|tcp_tcb|acpi) MAXLEN=65536 ;; *) MAXLEN=16384 ;; esac
    # Fork mode keeps fuzzing after a crash (each crash is saved to artifacts/ and triaged).
    target/x86_64-unknown-linux-gnu/release/"$t" "corpus/$t" \
        -fork="$PER" -ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1 \
        -timeout=10 -rss_limit_mb=2048 -max_total_time="$T" -max_len="$MAXLEN" \
        -artifact_prefix="artifacts/$t/" > "logs/${t}_${STAMP}.log" 2>&1 &
    PIDS+=($!)
done
TRIAGE_PID=0
trap 'echo; echo "Stopping..."; kill "${PIDS[@]}" 2>/dev/null; wait; python3 triage.py triage >/dev/null; echo "Bugs: fuzz/bugs/BUGS.md"; exit 130' INT TERM

START=$SECONDS
END=$((SECONDS + T))
NEXT_TRIAGE=$((SECONDS + 60))
while (( SECONDS < END )); do
    sleep 5
    # Triage in the background (minimizing a new bug takes a while) so the display keeps moving.
    if (( SECONDS >= NEXT_TRIAGE )) && ! kill -0 "$TRIAGE_PID" 2>/dev/null; then
        ( python3 triage.py triage 2>&1 | sed -u "s/^/[$(date +%H:%M)] /" >> "$TRIAGE_LOG" ) &
        TRIAGE_PID=$!
        NEXT_TRIAGE=$((SECONDS + 60))
    fi
    alive=0; for p in "${PIDS[@]}"; do kill -0 "$p" 2>/dev/null && alive=$((alive+1)); done
    draw "$(date +%H:%M:%S)  elapsed $(hms $((SECONDS-START)))  left $(hms $((END-SECONDS > 0 ? END-SECONDS : 0)))  ${alive}/${#PIDS[@]} targets running"
    (( alive )) || break
done
wait
python3 triage.py triage
echo "======================================"
echo " Done $(date)"
echo "======================================"
cat bugs/BUGS.md

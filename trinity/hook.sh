# rust-os Trinity harness (~/rust-os-fuzz/trinity.sh): run Trinity once per boot, then power off.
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

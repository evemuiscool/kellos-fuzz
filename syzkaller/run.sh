#!/usr/bin/env bash
# Rebuild the fuzzing kernel and syzkaller from their current sources, then fuzz until
# Ctrl-C. Dashboard: http://127.0.0.1:56741; crashes: work/workdir/crashes.
#
#   syzkaller/run.sh [--no-build]     (KELLOS and SYZ as for setup.sh)
#
# The kernel ELF of each build is kept in work/kernels (newest 10) for old crash logs.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
KELLOS="$(cd "${KELLOS:-$here/../../kellos}" && pwd)"
cd "${SYZ:-$here/work}"
if pgrep -x syz-manager >/dev/null; then echo "syzkaller is already running: stop it first (Ctrl-C in its terminal)" >&2; exit 1; fi
if [ "${1:-}" != --no-build ]; then
    "$KELLOS/tools/build-kcov.sh"
    mkdir -p kernels
    cp "$KELLOS/target/kcov/kellos" "kernels/kellos-$(date +%Y%m%d-%H%M%S)"
    ls -t kernels/* | tail -n +11 | xargs -r rm --
    # The manager and the executor have to be built together.
    ( unset GOROOT GOFLAGS; make -C syzkaller -j8 manager executor execprog repro TARGETOS=linux TARGETARCH=amd64 >build.log 2>&1 ) \
        || { tail -20 build.log >&2; exit 1; }
fi
exec syzkaller/bin/syz-manager -config kellos.cfg

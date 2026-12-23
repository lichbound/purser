#!/bin/sh
# Checkpoint test run: copy the checkout to WSL's own disk and run the suites there.
#
#   wsl -d Ubuntu-24.04 -- sh /mnt/e/Concepts/Purser/tools/checkpoint.sh [gateway|bosun|all]
#
# gateway (default): the full gateway suite once, then the flake-prone process files three times.
# bosun:             the full Bosun suite once, with the disposable file profile.
# all:               both.
#
# Why a copy: every process test starts several Python processes, and importing from /mnt/e
# (DrvFs) is far slower than from ext4. The snapshot also can't change under a long run.
# Only one heavy run at a time: a second one exits at once while the lock is held.
# Logs go to $PURSER_RUN/logs (default ~/purser-run/logs).
set -u

SRC=$(cd "$(dirname "$0")/.." && pwd)
DEST=${PURSER_RUN:-$HOME/purser-run}
WHAT=${1:-gateway}
# The Windows TPM helper has to run from /mnt/e: cmd.exe cannot start it from a \\wsl.localhost path.
TPM_TEST="tests/test_locker.py::test_tpm_backend_round_trip_on_this_platform"
FLAKY="tests/process/test_concurrency.py tests/process/test_crash.py tests/process/test_real_clock.py tests/process/test_push_service.py"

case $WHAT in gateway|bosun|all) ;; *) echo "usage: $0 [gateway|bosun|all]" >&2; exit 64 ;; esac

exec 9>/tmp/purser-tests.lock
if ! flock -n 9; then
    echo "Another heavy Purser test run is in progress (/tmp/purser-tests.lock). Not starting." >&2
    exit 75
fi

mkdir -p "$DEST"
if command -v rsync >/dev/null 2>&1; then
    rsync -a --delete --exclude .git --exclude .obsidian --exclude .runtime --exclude scratch \
        --exclude __pycache__ --exclude .pytest_cache --exclude /logs "$SRC"/ "$DEST"/  # keeps earlier logs
else
    find "$DEST" -mindepth 1 -maxdepth 1 ! -name logs -exec rm -rf {} +
    cp -a "$SRC"/. "$DEST"/ && rm -rf "$DEST/.git" "$DEST/.obsidian"
fi
LOGS="$DEST/logs/$(date +%Y%m%d-%H%M%S)"
mkdir -p "$LOGS"

PAR=""
if python3 -c "import xdist" 2>/dev/null; then PAR="-n auto"; else echo "pytest-xdist not installed: running serially."; fi

FAILED=""
run() {  # run <label> <dir> <pytest args...>; dir is under the copy unless absolute
    label=$1; dir=$2; shift 2
    case $dir in /*) ;; *) dir="$DEST/$dir" ;; esac
    echo "== $label"
    (cd "$dir" && "$@") >"$LOGS/$label.log" 2>&1
    status=$?
    tail -n 3 "$LOGS/$label.log"
    [ $status -eq 0 ] || FAILED="$FAILED $label"
}

if [ "$WHAT" != bosun ]; then
    run gateway-full gateway python3 -m pytest -q -rf $PAR --durations=25 --deselect "$TPM_TEST"
    run gateway-tpm "$SRC/gateway" python3 -m pytest -q -rf -p no:cacheprovider "$TPM_TEST"
    for i in 1 2 3; do
        run "gateway-flaky-$i" gateway python3 -m pytest -q -rf $PAR $FLAKY
    done
fi
if [ "$WHAT" != gateway ]; then
    run bosun-full Orchestrator env PYTHONPATH=../gateway/testsupport \
        python3 -m pytest -q -rf $PAR -p bosun_file_profile --basetemp=/tmp/bosun-tests
fi

echo
echo "Logs: $LOGS"
if [ -n "$FAILED" ]; then echo "FAILED:$FAILED"; exit 1; fi
echo "All checkpoint runs passed."

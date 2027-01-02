#!/usr/bin/env bash
# RFC-0041 step 2: captures lantern-boot-jitter-probe's figures from the board, over several starts, since they vary from one
# to the next. The image is on the board's disk already (scripts/make-image.sh with LANTERN_BOOT_BIN).
#
#   SERIAL=/dev/ttyUSB0 scripts/jitter-probe.sh
#
#   STARTS    how many power-ons (default: 3)
#   BOOT_WAIT seconds to wait for each, including the time a person takes (default: 1200)
#
# Keeps each start's console in hardware/k3-pico-itx/runs/<time>-jitter/. Exits nonzero if a start never finished.
set -u
cd "$(dirname "$0")/.." || exit 2
: "${SERIAL:?set SERIAL=/dev/ttyUSB0}"
STARTS=${STARTS:-3}
RUN="hardware/k3-pico-itx/runs/$(date -u +%Y%m%dT%H%M%SZ)-jitter"
READER=
trap '[ -n "$READER" ] && kill "$READER" 2>/dev/null' EXIT
stty -F "$SERIAL" 115200 raw -echo -echoe -echok -echoctl -echoke cs8 -cstopb -parenb || exit 2
mkdir -p "$RUN"
for n in $(seq 1 "$STARTS"); do
    log="$RUN/start$n.log"
    : >"$log"
    cat "$SERIAL" >>"$log" &
    READER=$!
    printf '\n>>> Start %s of %s: switch the board off, wait a few seconds, switch it on, then wait. <<<\n' "$n" "$STARTS"
    done=
    for _ in $(seq 1 "${BOOT_WAIT:-1200}"); do
        if grep -aq 'jitter-probe: done' "$log"; then
            done=1
            break
        fi
        if grep -aqE 'stick found, booting Bianbu|^PANIC' "$log"; then
            break
        fi
        sleep 1
    done
    kill "$READER" 2>/dev/null
    wait "$READER" 2>/dev/null
    READER=
    if [ -z "$done" ]; then
        grep -aq 'stick found' "$log" && echo 'The USB stick is still in, so the board started its own Linux. Shut it down, take the stick out, and run this again.'
        grep -a '^PANIC' -A2 "$log"
        echo "start $n didn't finish: $log"
        exit 1
    fi
    tr -d '\r' <"$log" | grep -a '^jitter-probe: [0-9]* accesses'
done
echo "recorded in $RUN: switch the board off when you like"

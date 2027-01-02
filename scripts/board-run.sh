#!/usr/bin/env bash
# RFC-0039 §9's runner: RFC-0032's proof, driven over a serial console instead of QEMU's pipe, so the same cases run on a
# real board. A person installs the disk image (lantern-mkdisk's, written to the board's NVMe drive) and power-cycles
# the board when asked; the runner types at the console and checks what it shows.
#
#   SERIAL=/dev/ttyUSB0 scripts/board-run.sh     the board, through a 3.3 V USB serial adapter at 115,200 baud
#   QEMU=1 scripts/board-run.sh                  the same runner against QEMU: it boots a bootable disk through EDK2 on a
#                                                pseudo-terminal, and "power-cycles" by restarting QEMU
#
#   BOARD     a name for the record (default: qemu, or k3-pico-itx with SERIAL)
#   BOOT_WAIT seconds to wait for the prompt, including the time a person takes to power-cycle (default: 180)
#   BOOT_IMAGE  the boot image on the disk, by absolute path, to compare its hash (default: QEMU's own build)
#   RECORD    1 to keep the console log and results under hardware/$BOARD/runs/ (default: 1 with SERIAL)
#
# Cases:
#   first boot   the console comes up; `run confined-fs-probe`, answered "always", finishes; a file is written
#   both         it states its RFC-0036 hardware tier and software-only limits (RFC-0039 §7)
#   both         `randomness` says the generator works (RFC-0041)
#   reboot       after a power cycle, the probe runs again without asking, and the file reads back
#
# Exits nonzero on any mismatch.
set -u
cd "$(dirname "$0")/.." || exit 2
WORK=$(mktemp -d)
QEMU_PID=
READER_PID=
cleanup() {
    [ -n "$READER_PID" ] && kill "$READER_PID" 2>/dev/null
    [ -n "$QEMU_PID" ] && kill "$QEMU_PID" 2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT
HOST=$(rustc -vV | sed -n 's/^host: //p')
TARGET=target/riscv64gc-unknown-none-elf/release
BOARD=${BOARD:-$([ -n "${SERIAL:-}" ] && echo k3-pico-itx || echo qemu)}
RECORD=${RECORD:-$([ -n "${SERIAL:-}" ] && echo 1 || echo 0)}
BOOT_WAIT=${BOOT_WAIT:-180}
# RFC-0040: whether the machine confines its disk: the K3 does, and QEMU with an IOMMU and the disk on PCIe.
if [ -z "${CONFINED:-}" ]; then
    case "$BOARD,${DISK_BUS:-virtio},${MACHINE:-virt}" in
    k3-pico-itx,* | qemu,nvme,*iommu-sys=on*) CONFINED=1 ;;
    *) CONFINED=0 ;;
    esac
fi
# RFC-0040: QEMU's IOMMU starts refusing everything, so the firmware couldn't read the disk; start it passing everything,
# as the K3's firmware leaves its own, until LanternOS turns it on.
IOMMU_START=()
case "${MACHINE:-}" in *iommu-sys=on*) IOMMU_START=(-global riscv-iommu-device.off=off) ;; esac
DISK_DEVICE=virtio-blk-device
[ "${DISK_BUS:-virtio}" = nvme ] && DISK_DEVICE=nvme,serial=lantern
[ -n "${SERIAL:-}" ] || [ -n "${QEMU:-}" ] || { echo "set SERIAL=/dev/ttyUSB0 (a board) or QEMU=1"; exit 2; }

if [ -n "${QEMU:-}" ]; then
    CODE="${EDK2_CODE:-/usr/share/qemu-efi-riscv64/RISCV_VIRT_CODE.fd}"
    VARS="${EDK2_VARS:-/usr/share/qemu-efi-riscv64/RISCV_VIRT_VARS.fd}"
    (cd efi-loader && cargo build -q --release) || exit 2
    (cd tools/elf2efi && cargo run -q --target "$HOST" -- ../../efi-loader/$TARGET/lantern-efi-loader "$WORK/BOOTRISCV64.EFI") || exit 2
    cargo build -q --release --bin lantern-boot-system || exit 2
    (cd tools/mkdisk && cargo run -q --target "$HOST" -- --out "$WORK/disk.img" --bootable --loader "$WORK/BOOTRISCV64.EFI" \
        --boot-image "$OLDPWD/$TARGET/lantern-boot-system" --package "$OLDPWD/assets/probe.lpkg" \
        --package "$OLDPWD/assets/fs-probe.lpkg") >/dev/null || exit 2
    cp "$VARS" "$WORK/vars.fd"
    BOOT_IMAGE=${BOOT_IMAGE:-$PWD/$TARGET/lantern-boot-system}
fi

failures=0
CASE=
fail() {
    printf 'FAIL  %-40s %s\n' "$CASE" "$1"
    failures=$((failures + 1))
}

# power_on: a fresh boot, its console appended to $WORK/out from here on.
power_on() {
    : >"$WORK/out"
    if [ -n "${QEMU:-}" ]; then
        qemu-system-riscv64 -machine "${MACHINE:-virt}",acpi=off ${SMP:+-smp "$SMP"} ${CPU:+-cpu "$CPU"} -m 256M -display none -serial pty -monitor none \
            -drive "if=pflash,unit=0,format=raw,readonly=on,file=$CODE" -drive "if=pflash,unit=1,format=raw,file=$WORK/vars.fd" \
            "${IOMMU_START[@]}" -global virtio-mmio.force-legacy=false -drive "if=none,format=raw,file=$WORK/disk.img,id=disk" \
            -device "$DISK_DEVICE,drive=disk" -device virtio-rng-device >"$WORK/qemu" 2>&1 &
        QEMU_PID=$!
        for _ in $(seq 1 50); do
            SERIAL=$(sed -n 's|.*redirected to \(/dev/pts/[0-9]*\).*|\1|p' "$WORK/qemu")
            [ -n "$SERIAL" ] && break
            sleep 0.1
        done
        [ -n "$SERIAL" ] || { echo "QEMU gave no pseudo-terminal"; exit 2; }
    else
        printf '\n>>> Power-cycle the board now (or power it on), then wait. <<<\n'
    fi
    stty -F "$SERIAL" 115200 raw -echo -echoe -echok -echoctl -echoke cs8 -cstopb -parenb || exit 2
    cat "$SERIAL" >>"$WORK/out" &
    READER_PID=$!
}

power_off() {
    kill "$READER_PID" 2>/dev/null
    wait "$READER_PID" 2>/dev/null
    READER_PID=
    if [ -n "${QEMU:-}" ]; then
        kill "$QEMU_PID" 2>/dev/null
        wait "$QEMU_PID" 2>/dev/null
        QEMU_PID=
    fi
}

type_line() {
    printf '%s\r' "$1" >"$SERIAL"
}

# expect <text> [seconds]: waits for it on the console (a real board's firmware takes its time).
expect() {
    local seconds=${2:-180}
    for _ in $(seq 1 $((seconds * 10))); do
        grep -aqF -- "$1" "$WORK/out" && return 0
        sleep 0.1
    done
    fail "no \"$1\" on the console"
    return 1
}

# check_tier: the machine's statement of its tier and limits. With CONFINED=1 (RFC-0040) its disk must be behind the IOMMU,
# and the missing confinement not among its limits; otherwise it must be.
check_tier() {
    grep -aqF 'system: hardware tier: ' "$WORK/out" || fail "didn't state its hardware tier"
    local limits want=2
    limits=$(grep -acF 'system: software-only limit: ' "$WORK/out")
    if [ "$CONFINED" = 1 ]; then
        grep -aqF 'system: IOMMU on: the disk ' "$WORK/out" || fail "didn't say its disk is confined"
        if [ -z "${QEMU:-}" ]; then
            grep -aqF 'no IOMMU confinement' "$WORK/out" && fail 'listed missing IOMMU confinement as a limit'
        else
            # QEMU's random-number device isn't on PCIe, so its IOMMU doesn't cover it. It must be the only one named.
            grep -aE 'no IOMMU confinement for: +random-number-generator *.?$' "$WORK/out" >/dev/null ||
                fail "didn't list only the random-number generator as unconfined"
            want=$((want + 1))
        fi
    else
        grep -aqF 'no IOMMU confinement' "$WORK/out" || fail "didn't list missing IOMMU confinement as a limit"
        want=$((want + 1))
    fi
    # The board is the K3, which must fence the devices LanternOS doesn't drive (RFC-0041); QEMU has no checkers.
    if [ -z "${QEMU:-}" ]; then
        grep -aqF 'system: devices fenced: ' "$WORK/out" || fail "didn't fence the devices it doesn't drive"
    else
        grep -aqF 'software-only limit: no fence' "$WORK/out" || fail "didn't list the missing fence as a limit"
        want=$((want + 1))
    fi
    [ "$limits" = "$want" ] || fail "want $want software-only limits, got $limits"
}

# check_randomness: the generator passed its health tests, and replaced the seed kept on the disk.
check_randomness() {
    type_line randomness
    expect 'passed their health tests; a seed kept on the disk, replaced at this start; ' 30
}

# check_measurements: the list of what booted (RFC-0041 step 5) has the boot image, and with BOOT_IMAGE its hash is that
# file's; the summary boot printed is the shell's. The summary is kept in $SUMMARY.
check_measurements() {
    type_line measurements
    expect '  summary  ' 30 || return
    sleep 1
    local got want
    got=$(tr -d '\r' <"$WORK/out" | awk '/^  boot image / { print $NF }' | tail -1)
    SUMMARY=$(tr -d '\r' <"$WORK/out" | awk '/^  summary / { print $NF }' | tail -1)
    [ ${#got} = 64 ] || fail "no hash for the boot image"
    if [ -n "${BOOT_IMAGE:-}" ]; then
        want=$(cd tools/mkdisk && cargo run -q --target "$HOST" -- --hash "$BOOT_IMAGE" | awk '{ print $1 }')
        [ "$got" = "$want" ] || fail "boot image: want $want, got $got"
    fi
    [ ${#SUMMARY} = 64 ] && grep -aqF "things; summary $SUMMARY" "$WORK/out" || fail "boot's summary isn't the shell's"
}

PROMPT='allow? [y]es once, [a]lways, [n]o, n[e]ver >'
DONE='lantern: "confined-fs-probe" finished.'
TEXT='kept across a power cycle'

CASE='first boot'
power_on
expect 'Type help for commands.' "$BOOT_WAIT" && {
    type_line 'run confined-fs-probe'
    expect "$PROMPT" 60 && type_line a && expect "$DONE" 60
    type_line "write 1 $TEXT" && expect 'written, as you.' 30
    check_randomness
    check_measurements
    FIRST_SUMMARY=${SUMMARY:-}
}
grep -aq PANIC "$WORK/out" && fail 'a panic'
check_tier
cp "$WORK/out" "$WORK/first.log"
power_off
[ "$failures" = 0 ] && printf 'ok    %s\n' "$CASE"

CASE='reboot'
before=$failures
power_on
expect 'Type help for commands.' "$BOOT_WAIT" && {
    type_line 'run confined-fs-probe'
    expect "$DONE" 60
    type_line 'read 1' && expect "  $TEXT" 30
    check_randomness
    check_measurements
    [ "${SUMMARY:-}" = "${FIRST_SUMMARY:-}" ] || fail 'the same software gave another summary after the restart'
}
grep -aqF "$PROMPT" "$WORK/out" && fail 'asked again: the decision was lost'
grep -aq PANIC "$WORK/out" && fail 'a panic'
check_tier
cp "$WORK/out" "$WORK/reboot.log"
power_off
[ "$failures" = "$before" ] && printf 'ok    %s\n' "$CASE"

if [ "$RECORD" = 1 ]; then
    RUN="hardware/$BOARD/runs/$(date -u +%Y%m%dT%H%M%SZ)"
    mkdir -p "$RUN"
    cp "$WORK/first.log" "$WORK/reboot.log" "$RUN/"
    { echo "board: $BOARD"; echo "commit: $(git describe --always --dirty)"; echo "failures: $failures"; } >"$RUN/result"
    echo "recorded in $RUN"
fi
[ "$failures" -eq 0 ] && echo 'all passed' || { echo "$failures failed"; exit 1; }

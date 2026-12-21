#!/usr/bin/env bash
# RFC-0040's proof, under QEMU with a RISC-V IOMMU: a hostile NVMe driver has its disk write outside the driver's memory.
#
#   IOMMU on     the write doesn't land; the IOMMU recorded the disk's ID and the address; nothing panicked.
#   IOMMU off    the same attack lands, so the first case passes for the right reason.
#   unusable     the system image refuses a machine whose IOMMU can't translate, and starts no driver.
#
# What the disk answers proves nothing: QEMU's says it succeeded even when its write was refused.
#
# Builds the hostile driver and lantern-boot-iommu-demo. Exits nonzero on any mismatch.
set -u
cd "$(dirname "$0")/.." || exit 2
WORK=$(mktemp -d)
QEMU_PID=
trap '[ -n "$QEMU_PID" ] && kill "$QEMU_PID" 2>/dev/null; rm -rf "$WORK"' EXIT
TARGET=target/riscv64gc-unknown-none-elf/release
MACHINE=${MACHINE:-virt,aia=aplic-imsic,iommu-sys=on}
truncate -s 16M "$WORK/disk.img"
(cd nvme-driver && cargo build -q --release --features hostile --target-dir target/hostile) || exit 2
cp nvme-driver/target/hostile/riscv64gc-unknown-none-elf/release/lantern-nvme-driver assets/hostile-nvme-driver.elf || exit 2

failures=0
fail() {
    printf 'FAIL  %-44s %s\n' "$CASE" "$1"
    failures=$((failures + 1))
}

# run <image> <text to wait for> [qemu options]
run() {
    local image=$1 text=$2
    shift 2
    qemu-system-riscv64 -machine "$MACHINE" ${SMP:+-smp "$SMP"} ${CPU:+-cpu "$CPU"} -bios default -nographic -m 256M "$@" \
        -drive "if=none,format=raw,file=$WORK/disk.img,id=disk" -device nvme,serial=lantern,drive=disk \
        -kernel "$TARGET/$image" </dev/null >"$WORK/out" 2>&1 &
    QEMU_PID=$!
    for _ in $(seq 1 600); do
        grep -aqF -- "$text" "$WORK/out" && break
        grep -aq PANIC "$WORK/out" && break
        sleep 0.1
    done
    sleep 0.3
    kill "$QEMU_PID" 2>/dev/null
    wait "$QEMU_PID" 2>/dev/null
    QEMU_PID=
    grep -aqF -- "$text" "$WORK/out" || { fail "no \"$text\""; tail -5 "$WORK/out"; }
}

finish() {
    [ "$failures" = "$before" ] && printf 'ok    %s\n' "$CASE"
}

CASE='IOMMU on: refused, and recorded'
before=$failures
cargo build -q --release --bin lantern-boot-iommu-demo || exit 2
run lantern-boot-iommu-demo 'iommu-demo: REFUSED'
grep -aq PANIC "$WORK/out" && fail 'a panic'
device=$(sed -nE 's/.*the IOMMU is on: device (0x[0-9a-f]+) .*/\1/p' "$WORK/out")
target=$(sed -nE 's/.*have the disk write to (0x[0-9a-f]+).*/\1/p' "$WORK/out")
grep -aqE "the IOMMU recorded [0-9]+: first, cause [0-9]+, device $device, address $target" "$WORK/out" ||
    fail "want a fault for device $device at $target, got: $(grep -a 'IOMMU recorded' "$WORK/out")"
grep -a 'iommu-demo: the' "$WORK/out" | sed 's/^/      /'
finish

CASE='IOMMU off: the same attack lands'
before=$failures
cargo build -q --release --bin lantern-boot-iommu-demo --features iommu-off || exit 2
# QEMU's IOMMU starts refusing everything; `off=off` starts it passing everything, as the K3's firmware leaves its own.
run lantern-boot-iommu-demo 'iommu-demo: LANDED' -global riscv-iommu-device.off=off
grep -a 'iommu-demo: the' "$WORK/out" | sed 's/^/      /'
finish
cargo build -q --release --bin lantern-boot-iommu-demo || exit 2

CASE='an IOMMU that cannot be used: refused'
before=$failures
cargo build -q --release --bin lantern-boot-system || exit 2
run lantern-boot-system "this machine's IOMMU can't be turned on" -global riscv-iommu-device.s-stage=off
grep -aqF 'Type help for commands.' "$WORK/out" && fail 'it started anyway'
finish

[ "$failures" -eq 0 ] && echo 'all matched' || { echo "$failures mismatched"; exit 1; }

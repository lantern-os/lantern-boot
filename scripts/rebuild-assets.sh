#!/usr/bin/env bash
# Rebuilds the programs the boot images embed, and copies them into assets/. They're published with this repository, so the
# paths of the machine that builds them are replaced: the compiler writes source paths into a program, for its panics.
#
#   scripts/rebuild-assets.sh            all of them
#   scripts/rebuild-assets.sh shell.elf  only those named
#
# Needs lantern-shell and lantern-runtime checked out beside lantern-boot. The packages in assets/ hold modules compiled by
# the Wasmtime version confined-runtime.elf was built with, so rebuilding that one with another version needs them rebuilt too.
# Fails, having said which, if a program still holds a path under this user's home.
set -eu
cd "$(dirname "$0")/.."
BOOT=$(pwd)
ALL=$(dirname "$BOOT")
CARGO_DIR=${CARGO_HOME:-$HOME/.cargo}
TARGET=riscv64gc-unknown-none-elf
# The last rule that matches a path wins. This adds to each program's own flags, which hold its linker script.
FLAGS="target.$TARGET.rustflags=['--remap-path-prefix=$HOME=/build','--remap-path-prefix=$ALL=/lantern','--remap-path-prefix=$CARGO_DIR=/cargo']"

# build <crate directory> <binary> <asset> [feature]
build() {
    [ ${#WANT[@]} -eq 0 ] || [[ " ${WANT[*]} " == *" $3 "* ]] || return 0
    (cd "$ALL/$1" && cargo build -q --release --bin "$2" --target "$TARGET" --config "$FLAGS" --target-dir "target/assets${4:+-$4}" ${4:+--features "$4"})
    cp "$ALL/$1/target/assets${4:+-$4}/$TARGET/release/$2" "assets/$3"
    BUILT+=("assets/$3")
}

WANT=("$@")
BUILT=()
build lantern-boot/keystore-service lantern-keystore-service keystore-service.elf
build lantern-boot/store-service lantern-store-service store-service.elf
build lantern-boot/blk-driver lantern-blk-driver blk-driver.elf
build lantern-boot/nvme-driver lantern-nvme-driver nvme-driver.elf
build lantern-boot/volume lantern-volume volume.elf
build lantern-boot/inference-service lantern-inference-service inference-service.elf
build lantern-boot/rng-driver lantern-rng-driver rng-driver.elf
build lantern-boot/rng-driver lantern-k3-rng k3-rng.elf
build lantern-boot/net-driver lantern-net-driver net-driver.elf
build lantern-boot/net lantern-net net.elf
build lantern-boot/wallet lantern-wallet wallet.elf
build lantern-boot/frame-client lantern-frame-client frame-client.elf
build lantern-boot/keystore-client lantern-keystore-client keystore-client.elf
build lantern-boot/store-client lantern-store-client store-client.elf
build lantern-shell/shell lantern-shell shell.elf
build lantern-shell/policy-store lantern-policy-store policy-store.elf
build lantern-shell/policy-store lantern-policy-store policy-store-small-audit.elf small-audit-sectors
build lantern-shell/archiver lantern-archiver archiver.elf
build lantern-shell/archiver lantern-archiver archiver-small-audit.elf small-audit-sectors
build lantern-shell/launch-binder lantern-launch-binder launch-binder.elf
build lantern-shell/launcher lantern-launcher launcher.elf
build lantern-runtime/confined-runtime lantern-confined-runtime confined-runtime.elf
build lantern-runtime/riscv64-probe lantern-runtime-riscv64-probe wasm-probe.elf bin
[ ${#BUILT[@]} -gt 0 ] || { echo "no such program: $*"; exit 2; }

if grep -alF "$HOME/" "${BUILT[@]}"; then
    echo "these still hold paths under $HOME"
    exit 1
fi
echo "rebuilt ${#BUILT[@]} programs"

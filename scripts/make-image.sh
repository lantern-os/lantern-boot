#!/usr/bin/env bash
# Builds an installable LanternOS disk ([RFC-0032](../../lantern-rfcs/rfcs/0032-installing-a-bootable-disk.md)): the EFI
# loader, converted to PE/COFF; the interactive system's boot image; and a bootable GPT disk holding both on its EFI System
# Partition, with the packages in assets/ on its packages partition, an empty store, an erased policy log, and the
# language model ([RFC-0034](../../lantern-rfcs/rfcs/0034-local-inference-and-a-file-assistant.md)) on its model
# partition, from `scripts/get-model.sh`, which downloads it once.
#
#   scripts/make-image.sh <out.img> [package.lpkg ...]
#       default packages: assets/probe.lpkg assets/fs-probe.lpkg assets/file-assistant.lpkg assets/greeter.lpkg
#   LANTERN_NO_MODEL=1    leave the model out: no download, and the inference service refuses every call
#   LANTERN_BOOT_BIN=…    another boot image in place of lantern-boot-system, such as lantern-boot-iommu-demo (RFC-0040), and
#   LANTERN_FEATURES=…    its Cargo features, such as iommu-off
#
# Boot it as README.md shows. Rebuilding over an image erases what was on it.
set -eu
CALLER=$(pwd)
cd "$(dirname "$0")/.."
BOOT=$(pwd)
OUT=${1:?usage: scripts/make-image.sh <out.img> [package.lpkg ...]}
shift
case "$OUT" in /*) ;; *) OUT="$CALLER/$OUT" ;; esac
# Paths given are the caller's; the defaults are this repository's.
[ $# -gt 0 ] || { CALLER=$BOOT; set -- assets/probe.lpkg assets/fs-probe.lpkg assets/file-assistant.lpkg assets/greeter.lpkg; }
HOST=$(rustc -vV | sed -n 's/^host: //p')
TARGET=target/riscv64gc-unknown-none-elf/release
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

(cd efi-loader && cargo build -q --release)
(cd tools/elf2efi && cargo run -q --target "$HOST" -- "$BOOT/efi-loader/$TARGET/lantern-efi-loader" "$WORK/BOOTRISCV64.EFI")
BIN=${LANTERN_BOOT_BIN:-lantern-boot-system}
cargo build -q --release --bin "$BIN" ${LANTERN_FEATURES:+--features "$LANTERN_FEATURES"}
packages=()
for p in "$@"; do
    case "$p" in /*) packages+=(--package "$p") ;; *) packages+=(--package "$CALLER/$p") ;; esac
done
model=()
[ -n "${LANTERN_NO_MODEL:-}" ] || model=(--model "$(scripts/get-model.sh)")
(cd tools/mkdisk && cargo run -q --target "$HOST" -- --out "$OUT" --bootable --loader "$WORK/BOOTRISCV64.EFI" \
    --boot-image "$BOOT/$TARGET/$BIN" "${packages[@]}" "${model[@]}")

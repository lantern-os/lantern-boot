# Device-tree fixtures

Real device trees for `src/fdt.rs` and `src/platform.rs`'s host tests
([RFC-0039](../../lantern-rfcs/rfcs/0039-bring-up-on-the-k3-pico-itx.md)).

| File | What it is | How it was made |
|---|---|---|
| `qemu-virt.dtb` | QEMU 10.2.1's `virt` machine, 256 MiB, PLIC | `qemu-system-riscv64 -machine virt,dumpdtb=qemu-virt.dtb -m 256M` |
| `qemu-virt-aia.dtb` | The same with AIA: machine- and supervisor-level APLICs and IMSICs | `-machine virt,aia=aplic-imsic,dumpdtb=qemu-virt-aia.dtb -m 256M` |
| `qemu-virt-iommu.dtb` | The AIA one with a RISC-V IOMMU as a platform device ([RFC-0040](../../lantern-rfcs/rfcs/0040-iommu-confined-drivers.md)) | `-machine virt,aia=aplic-imsic,iommu-sys=on,dumpdtb=qemu-virt-iommu.dtb -m 256M` |
| `k3-pico-itx.dtb` | The Banana Pi K3 Pico-ITX (8 GB), as its firmware hands it to Linux: U-Boot 2022.10 built 2026-12-03, from Bianbu 4.0.9 | The board's `/sys/firmware/fdt`, read on 2026-12-11; its `serial-number` overwritten with `0`s and its Ethernet MAC addresses with zeros, byte for byte, so the layout is unchanged. Built from SpacemiT's `k3-pico-itx.dts` (SPDX `GPL-2.0 OR MIT`) |

QEMU's trees are the ones QEMU builds, before OpenSBI or EDK2 adjust them; firmware may add `reserved-memory` nodes and
remove machine-level controllers. The K3's is the firmware's (RFC-0039 §8's pre-flight copy), not the vendor kernel's
source: it adds a framebuffer and machine-mode reservations, and a memory-reservation block for the initrd U-Boot loaded.
A firmware update can change it, so a refreshed copy names the firmware it came from, as this row does.

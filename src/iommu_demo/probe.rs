//! Diagnosis, only with the `iommu-probe` feature: boot itself has the NVMe controller identify itself into the driver's
//! memory through the IOMMU, set up a step further each time, and prints what the IOMMU says after each. Every wait ends.

use crate::iommu::{self, Tables, Window};
use crate::launch::Nvme;
use lantern_hal::riscv64_flush_for_dma as flush;

// The port's APMU registers (U-Boot's names): device command, and control logic right after it.
const LTSSM_EN: u32 = 1 << 6;
const APP_HOLD_PHY_RST: u32 = 1 << 30;
const SOFT_RESET: u32 = 1 << 0;
const PERSTN_OE: u32 = 1 << 24;
const PERSTN_OUT: u32 = 1 << 25;
const IGNORE_PERSTN: u32 = 1 << 31;

fn r32(a: usize) -> u32 {
    // SAFETY: every address given is a device register or DMA memory, identity-reachable in boot's S-mode.
    unsafe { core::ptr::read_volatile(a as *const u32) }
}
fn w32(a: usize, v: u32) {
    // SAFETY: as `r32`.
    unsafe { core::ptr::write_volatile(a as *mut u32, v) }
}
fn r64(a: usize) -> u64 {
    // SAFETY: as `r32`.
    unsafe { core::ptr::read_volatile(a as *const u64) }
}
fn w64(a: usize, v: u64) {
    // SAFETY: as `r32`.
    unsafe { core::ptr::write_volatile(a as *mut u64, v) }
}
fn fence() {
    // SAFETY: only orders accesses.
    unsafe { core::arch::asm!("fence iorw, iorw") };
}
/// Waits up to `ms` for `done`.
fn until(ms: u64, mut done: impl FnMut() -> bool) -> bool {
    let now = || {
        let t: u64;
        // SAFETY: reads the time counter.
        unsafe { core::arch::asm!("rdtime {}", out(reg) t) };
        t
    };
    let end = now() + crate::platform::get().timebase_hz / 1000 * ms;
    while now() < end {
        if done() {
            return true;
        }
    }
    done()
}

fn identify(regs: usize, mem: usize) {
    let (sq, cq, data) = (mem, mem + 0x1000, mem + 0x2000);
    // SAFETY: the driver's DMA memory, which nothing uses yet.
    unsafe { core::ptr::write_bytes(mem as *mut u8, 0, 0x3000) };
    flush(mem, 0x3000);
    let stride = 4usize << (r64(regs) >> 32 & 0xf);
    w32(regs + 0x14, 0);
    let stopped = until(3000, || r32(regs + 0x1c) & 1 == 0);
    w32(regs + 0x24, 15 << 16 | 15);
    for (at, v) in [(0x28, sq), (0x30, cq)] {
        w32(regs + at, v as u32);
        w32(regs + at + 4, (v >> 32) as u32);
    }
    fence();
    w32(regs + 0x14, 4 << 20 | 6 << 16 | 1);
    let ready = until(5000, || r32(regs + 0x1c) & 3 != 0);
    crate::println!("probe:   controller stopped={stopped} ready={ready} csts={:#x}", r32(regs + 0x1c));
    w32(sq, 6);
    w64(sq + 24, data as u64);
    w32(sq + 40, 1);
    flush(sq, 64);
    fence();
    w32(regs + 0x1000, 1);
    let answered = until(2000, || {
        flush(cq, 64);
        r32(cq + 12) >> 16 & 1 == 1
    });
    flush(data, 64);
    crate::println!(
        "probe:   identify answered={answered} dw3={:#x} data={:#x} csts={:#x} (stride {stride})",
        r32(cq + 12),
        r64(data),
        r32(regs + 0x1c)
    );
}

fn state(io: usize, bypass: Option<(u64, u32)>, faults: usize) {
    crate::println!(
        "probe:   fctl={:#x} ddtp={:#x} cqb={:#x} cqh/t={}/{} fqb={:#x} fqh/t={}/{} cqcsr={:#x} fqcsr={:#x} ipsr={:#x} bypass={:#x}",
        r32(io + 8), r64(io + 0x10), r64(io + 0x18), r32(io + 0x20), r32(io + 0x24), r64(io + 0x28), r32(io + 0x30),
        r32(io + 0x34), r32(io + 0x48), r32(io + 0x4c), r32(io + 0x54), bypass.map_or(0, |(a, _)| r32(a as usize))
    );
    flush(faults, 4096);
    for i in 0..(r32(io + 0x34) as usize).min(6) {
        let f = faults + i * 32;
        crate::println!(
            "probe:   fault {i}: cause {} type {} device {:#x} iotval {:#x} iotval2 {:#x}",
            r64(f) & 0xfff, r64(f) >> 34 & 0x3f, r64(f) >> 40, r64(f + 16), r64(f + 24)
        );
    }
}

/// # Safety
/// Boot's, before any program runs; `nvme` unused by anything else, `mem` its driver's 2 MiB, `tables` never shared.
pub unsafe fn run(nvme: &Nvme, mem: usize, tables: *mut Tables) -> ! {
    let found = crate::platform::get().iommu.expect("no IOMMU");
    let (io, t) = (found.registers as usize, tables as usize);
    let faults = t + size_of::<Tables>() - 4096;
    let bypass = found.bypass.map(|(a, b)| (a as usize, b));
    let confine = |id: u32| iommu::Bypass::of(&found, [id]);
    crate::println!("probe: IOMMU {io:#x} capabilities {:#x}, tables {t:#x}, memory {mem:#x}", r64(io));
    crate::println!("probe: 0: as the firmware left it");
    state(io, found.bypass, faults);
    nvme.start_dma();
    identify(nvme.paddr, mem);
    w32(nvme.paddr + 0x14, 0);

    crate::println!("probe: 1: no bypass, IOMMU in pass-through (Bare)");
    w64(io + 0x10, 1);
    crate::println!("probe:   settled={}", until(1000, || r64(io + 0x10) & 0x10 == 0));
    if let Some((a, b)) = bypass {
        w32(a, r32(a) & !b);
    }
    fence();
    state(io, found.bypass, faults);
    identify(nvme.paddr, mem);
    w32(nvme.paddr + 0x14, 0);

    // The order Linux uses: bypass is cleared (above) BEFORE the link is trained. Boot retrains port A's link now, in two
    // strengths, then finds the disk again (PERST# wipes its BAR) and asks it to identify itself, in Bare and through the
    // real tables. U-Boot's sequence (pcie_dw_spacemit.c, k3-br-v1.0.y); registers in the port's APMU block.
    let host = crate::platform::get().pci().find_map(|pci| match pci.config {
        crate::platform::PciConfig::DesignWare { control, link, .. } => Some((control as usize, link.base as usize)),
        _ => None,
    });
    let (control, link) = host.expect("not a DesignWare host");
    let logic = control + 4;
    for (n, soft) in [(2, false), (3, true)] {
        crate::println!(
            "probe: {n}: retrain port A{}, IOMMU in Bare, bypass cleared",
            if soft { " with the controller's soft reset" } else { ", controller kept" }
        );
        w64(io + 0x10, 0);
        until(1000, || r64(io + 0x10) & 0x10 == 0);
        w64(io + 0x10, 1);
        until(1000, || r64(io + 0x10) & 0x10 == 0);
        if let Some((a, b)) = bypass {
            w32(a, r32(a) & !b);
        }
        crate::println!("probe:   before: control={:#x} logic={:#x} link={:#x}", r32(control), r32(logic), r32(link + 4));
        // Link training off; PERST# driven low.
        w32(control, r32(control) & !LTSSM_EN);
        w32(logic, (r32(logic) | IGNORE_PERSTN | PERSTN_OE) & !PERSTN_OUT);
        if soft {
            w32(logic, r32(logic) | SOFT_RESET);
            r32(logic);
            until(2, || false);
            w32(logic, r32(logic) & !SOFT_RESET);
        }
        until(100, || false);
        w32(logic, r32(logic) | PERSTN_OUT);
        until(100, || false);
        w32(control, (r32(control) & !APP_HOLD_PHY_RST) | LTSSM_EN);
        // SAFETY: the port's `link` block, from the device tree; the port is on.
        let up = until(1000, || unsafe { crate::designware::link_up(link) });
        until(1, || false);
        crate::println!(
            "probe:   link up={up}: control={:#x} logic={:#x} link={:#x} bypass={:#x}",
            r32(control), r32(logic), r32(link + 4), bypass.map_or(0, |(a, _)| r32(a))
        );
        if !up {
            continue;
        }
        let Some(again) = crate::launch::find_nvme() else {
            crate::println!("probe:   the disk isn't found again");
            continue;
        };
        crate::println!("probe:   disk again at {:#x}, device {:?}", again.paddr, again.device_id);
        again.start_dma();
        identify(again.paddr, mem);
        state(io, found.bypass, faults);
        w32(again.paddr + 0x14, 0);
        until(3000, || r32(again.paddr + 0x1c) & 1 == 0);

        crate::println!("probe:   and through the real tables");
        let window = [Window { device_id: again.device_id.expect("not behind it"), base: mem as u64 }];
        // SAFETY: this function's contract.
        let on = unsafe { iommu::enable(io, &mut *tables, &window, confine(window[0].device_id), flush) };
        crate::println!("probe:   enable: {on:?}");
        identify(again.paddr, mem);
        state(io, found.bypass, faults);
        w32(again.paddr + 0x14, 0);
        until(3000, || r32(again.paddr + 0x1c) & 1 == 0);
    }
    crate::println!("probe: done");
    loop {
        core::hint::spin_loop();
    }
}

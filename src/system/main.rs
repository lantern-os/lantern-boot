//! `lantern-boot-system` — [RFC-0026](../../../lantern-rfcs/rfcs/0026-trusted-path-and-consent.md)'s interactive system
//! image. See `loader.rs`. Once the shell runs, nothing here writes to the console: the trap handler only dispatches.
#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
#![forbid(unsafe_op_in_unsafe_fn)]

#[cfg(target_arch = "riscv64")]
#[path = "../designware.rs"]
mod designware;
#[path = "../iommu.rs"]
mod iommu;
#[path = "../iopmp.rs"]
mod iopmp;
#[path = "../elf.rs"]
mod elf;
#[cfg(target_arch = "riscv64")]
#[path = "../jitter.rs"]
mod jitter;

#[path = "../measure.rs"]
mod measure;

#[path = "../fdt.rs"]
mod fdt;
#[path = "../platform.rs"]
mod platform;
#[cfg(target_arch = "riscv64")]
#[path = "../entry.rs"]
mod entry;
#[cfg(target_arch = "riscv64")]
#[path = "../pmm.rs"]
mod pmm;
#[cfg(target_arch = "riscv64")]
#[path = "../uart.rs"]
mod uart;
#[cfg(target_arch = "riscv64")]
#[path = "../launch.rs"]
mod launch;
#[cfg(target_arch = "riscv64")]
mod loader;

#[cfg(target_arch = "riscv64")]
use core::fmt::Write;
#[cfg(target_arch = "riscv64")]
use core::panic::PanicInfo;

#[cfg(target_arch = "riscv64")]
use lantern_hal::{Hal, TrapFrame};

#[cfg(target_arch = "riscv64")]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    let _ = writeln!(uart::Uart, "PANIC: {info}");
    loop {
        core::hint::spin_loop();
    }
}

/// Narrates the demo's one syscall from S-mode, same `Signal` convention
/// every other demo's trap handler uses.
#[cfg(target_arch = "riscv64")]
fn system_trap_handler(frame: &mut TrapFrame) {
    // No narration: the console is the shell's (ADR-0031).
    lantern_kernel::kernel_trap_handler(frame);
}

#[cfg(target_arch = "riscv64")]
#[unsafe(no_mangle)]
extern "C" fn boot_main(hartid: usize, dtb: usize) -> ! {
    println!();
    println!("LanternOS lantern-boot-system -- the interactive system image (RFC-0026)");
    println!("hartid={hartid} dtb={dtb:#x}");

    // SAFETY: `dtb` is the FDT pointer OpenSBI passed in `a1`.
    // SAFETY: first thing, with the hart and device tree the firmware passed.
    unsafe { platform::discover(hartid, dtb) };
    let mem_end = pmm::general_memory_end();

    // SAFETY: called exactly once, here, before any trap can occur.
    unsafe {
        lantern_hal::Hardware::install_trap_handler(system_trap_handler);
    }
    println!("trap handler installed");

    // SAFETY: called exactly once, here, immediately after installing the
    // trap handler and before anything else could trap.
    unsafe { loader::run(mem_end) }
}

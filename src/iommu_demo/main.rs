//! `lantern-boot-iommu-demo` — [RFC-0040](../../../lantern-rfcs/rfcs/0040-iommu-confined-drivers.md)'s proof that a hostile
//! driver's device can't reach memory outside its driver's. See `loader.rs`, and `scripts/iommu-demo.sh` for how it's run.
#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
#![forbid(unsafe_op_in_unsafe_fn)]

#[path = "../elf.rs"]
mod elf;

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
#[path = "../designware.rs"]
mod designware;
#[cfg(target_arch = "riscv64")]
#[path = "../iommu.rs"]
mod iommu;
#[cfg(target_arch = "riscv64")]
#[path = "../launch.rs"]
mod launch;
#[cfg(target_arch = "riscv64")]
mod loader;
#[cfg(all(target_arch = "riscv64", feature = "iommu-probe"))]
mod probe;

#[cfg(target_arch = "riscv64")]
use core::fmt::Write;
#[cfg(target_arch = "riscv64")]
use core::panic::PanicInfo;

#[cfg(target_arch = "riscv64")]
use lantern_hal::{Hal, TrapFrame};
#[cfg(target_arch = "riscv64")]
use lantern_kernel::syscall::SyscallNumber;

#[cfg(target_arch = "riscv64")]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    let _ = writeln!(uart::Uart, "PANIC: {info}");
    loop {
        core::hint::spin_loop();
    }
}

/// When the hostile driver reports, says what its attack did: boot's own look at the memory and the IOMMU, not the driver's
/// word. The demo ends there.
#[cfg(target_arch = "riscv64")]
fn iommu_demo_trap_handler(frame: &mut TrapFrame) {
    let syscall = SyscallNumber::from_usize(frame.syscall_number());
    let incoming = [frame.mr(0), frame.mr(1), frame.mr(2)];
    lantern_kernel::kernel_trap_handler(frame);
    if let Some(SyscallNumber::Signal) = syscall {
        match incoming[0] {
            cptr if cptr == loader::DRIVER_REPORT_CPTR => loader::verdict(incoming[1], incoming[2]),
            cptr if cptr == loader::DRIVER_FAILURE_CPTR => println!("iommu-demo: the driver failed at step {}", incoming[1]),
            _ => {}
        }
    }
}

#[cfg(target_arch = "riscv64")]
#[unsafe(no_mangle)]
extern "C" fn boot_main(hartid: usize, dtb: usize) -> ! {
    println!();
    println!("LanternOS lantern-boot-iommu-demo -- a hostile NVMe driver (RFC-0040)");
    println!("hartid={hartid} dtb={dtb:#x}");

    // SAFETY: `dtb` is the FDT pointer OpenSBI passed in `a1`.
    // SAFETY: first thing, with the hart and device tree the firmware passed.
    unsafe { platform::discover(hartid, dtb) };
    let mem_end = pmm::general_memory_end();

    // SAFETY: called exactly once, here, before any trap can occur.
    unsafe {
        lantern_hal::Hardware::install_trap_handler(iommu_demo_trap_handler);
    }
    println!("trap handler installed");

    // SAFETY: called exactly once, here, immediately after installing the
    // trap handler and before anything else could trap.
    unsafe { loader::run(mem_end) }
}

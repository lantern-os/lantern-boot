//! `lantern-boot-fence-demo` — [RFC-0041](../../../lantern-rfcs/rfcs/0041-root-of-trust-on-the-k3.md) step 4's proof, on the
//! K3 only: a device writes over this image's own memory, and the IOPMP fence ([`iopmp`]) refuses it.
//!
//! No program runs: boot itself plays the hostile driver. In order, each step printed before it's taken, so a run that
//! stops shows where:
//! 1. The fence goes up, one checker at a time, with the ranges the system image gives the disk.
//! 2. **The attack:** the random-number block, which has a DMA engine of its own on the security engine's path, is told to
//!    write over a page of this image.
//! 3. **The second fence:** with the IOMMU still passing everything through, as the firmware left it, the disk is told to
//!    write outside its range. Only the checker on its path can refuse that.
//! 4. **What must still work:** the IOMMU goes on, and the disk identifies itself into its own memory.
//!
//! With the `fence-off` feature step 1 is skipped, and both writes must land: otherwise the refusals would prove nothing.
#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
#![forbid(unsafe_op_in_unsafe_fn)]

#[path = "../elf.rs"]
mod elf;
#[path = "../fdt.rs"]
mod fdt;
#[path = "../iommu.rs"]
#[allow(dead_code)] // this image uses only part of it
mod iommu;
#[path = "../iopmp.rs"]
#[allow(dead_code)] // as above
mod iopmp;
#[path = "../platform.rs"]
mod platform;
#[cfg(target_arch = "riscv64")]
#[path = "../designware.rs"]
mod designware;
#[cfg(target_arch = "riscv64")]
#[path = "../entry.rs"]
mod entry;
#[cfg(target_arch = "riscv64")]
#[path = "../launch.rs"]
#[allow(dead_code)] // as above
mod launch;
#[cfg(target_arch = "riscv64")]
#[path = "../pmm.rs"]
#[allow(dead_code)] // as above
mod pmm;
#[cfg(target_arch = "riscv64")]
#[path = "../uart.rs"]
mod uart;
#[cfg(target_arch = "riscv64")]
mod attack;

#[cfg(target_arch = "riscv64")]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    use core::fmt::Write;
    let _ = writeln!(uart::Uart, "PANIC: {info}");
    loop {
        core::hint::spin_loop();
    }
}

/// Nothing here should trap. If a register can't be reached, say which and stop; entered straight from `stvec`, on the
/// stack the fault happened on, and never returns.
#[cfg(target_arch = "riscv64")]
extern "C" fn fence_demo_trap() -> ! {
    let (cause, value, pc): (usize, usize, usize);
    // SAFETY: reads trap CSRs.
    unsafe { core::arch::asm!("csrr {}, scause", "csrr {}, stval", "csrr {}, sepc", out(reg) cause, out(reg) value, out(reg) pc) };
    println!("fence-demo: TRAP scause={cause:#x} stval={value:#x} sepc={pc:#x}; stopping");
    loop {
        core::hint::spin_loop();
    }
}

#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(
    ".balign 4",
    ".global fence_demo_trap_entry",
    "fence_demo_trap_entry:",
    "j {handler}",
    handler = sym fence_demo_trap,
);

#[cfg(target_arch = "riscv64")]
#[unsafe(no_mangle)]
extern "C" fn boot_main(hartid: usize, dtb: usize) -> ! {
    println!();
    println!("LanternOS lantern-boot-fence-demo -- devices writing where they shouldn't (RFC-0041)");
    // SAFETY: first thing, with the hart and device tree the firmware passed.
    unsafe { platform::discover(hartid, dtb) };
    unsafe extern "C" {
        fn fence_demo_trap_entry();
    }
    // SAFETY: points traps at `fence_demo_trap`, which never returns; nothing else here takes traps.
    unsafe { core::arch::asm!("csrw stvec, {}", in(reg) fence_demo_trap_entry as *const () as usize) };
    assert!(platform::get().k3, "this demo needs a K3: nothing else has its checkers");
    // SAFETY: called once, on a K3, with no program running and nothing else using any device.
    unsafe { attack::run() };
    println!("fence-demo: done");
    loop {
        core::hint::spin_loop();
    }
}

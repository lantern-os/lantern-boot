//! `lantern-boot-k3-inventory` — [RFC-0041](../../../lantern-rfcs/rfcs/0041-root-of-trust-on-the-k3.md)'s step 1: a
//! read-only look at the K3's security state, before anything is designed on top of it.
//!
//! It writes no register except the NVMe controller's, for one `IDENTIFY` (as RFC-0040's probe did). It never prints a key
//! bank's contents: banks 1, 2 and 8–11 are reported only as blank or not, and the NVMe drive's serial number is skipped.
//! Some blocks hang the machine when read with their clock off, so it prints what it's about to read before each, most
//! certain first: a run that stops shows where.
//!
//! With the `inventory-writes` feature it runs the second probe instead ([`writes`]), whose every write a reset undoes: an
//! entry of two IOPMP checkers that are off, and the random-number block's clock and controls.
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
#[allow(dead_code)] // this image uses only part of it
mod pmm;
#[cfg(target_arch = "riscv64")]
#[path = "../uart.rs"]
mod uart;
#[cfg(target_arch = "riscv64")]
#[path = "../designware.rs"]
mod designware;
#[cfg(target_arch = "riscv64")]
#[path = "../launch.rs"]
#[allow(dead_code)] // this image uses only part of it
mod launch;

#[cfg(target_arch = "riscv64")]
use core::fmt::Write;
#[cfg(target_arch = "riscv64")]
use core::panic::PanicInfo;

#[cfg(target_arch = "riscv64")]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    let _ = writeln!(uart::Uart, "PANIC: {info}");
    loop {
        core::hint::spin_loop();
    }
}

/// Nothing here should trap; if a read does (a protected or absent address), say which and stop. Entered straight from
/// `stvec`, on the stack the fault happened on, which is still good: it never returns.
#[cfg(target_arch = "riscv64")]
extern "C" fn inventory_trap() -> ! {
    let (cause, value, pc): (usize, usize, usize);
    // SAFETY: reads trap CSRs.
    unsafe { core::arch::asm!("csrr {}, scause", "csrr {}, stval", "csrr {}, sepc", out(reg) cause, out(reg) value, out(reg) pc) };
    println!("inventory: TRAP scause={cause:#x} stval={value:#x} sepc={pc:#x}; stopping");
    println!("inventory: done");
    loop {
        core::hint::spin_loop();
    }
}

#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(
    ".balign 4",
    ".global inventory_trap_entry",
    "inventory_trap_entry:",
    "j {handler}",
    handler = sym inventory_trap,
);

#[cfg(target_arch = "riscv64")]
fn r32(a: usize) -> u32 {
    // SAFETY: every address given is a device register or memory boot can reach, identity-mapped in S-mode.
    unsafe { core::ptr::read_volatile(a as *const u32) }
}
#[cfg(target_arch = "riscv64")]
fn w32(a: usize, v: u32) {
    // SAFETY: only the NVMe controller's registers and its queue memory.
    unsafe { core::ptr::write_volatile(a as *mut u32, v) }
}
#[cfg(all(target_arch = "riscv64", feature = "inventory-writes"))]
#[path = "writes.rs"]
mod writes;

#[cfg(target_arch = "riscv64")]
fn r64(a: usize) -> u64 {
    // SAFETY: as `r32`.
    unsafe { core::ptr::read_volatile(a as *const u64) }
}
#[cfg(target_arch = "riscv64")]
fn now() -> u64 {
    let t: u64;
    // SAFETY: reads the time counter.
    unsafe { core::arch::asm!("rdtime {}", out(reg) t) };
    t
}
#[cfg(target_arch = "riscv64")]
fn until(ms: u64, mut done: impl FnMut() -> bool) -> bool {
    let end = now() + platform::get().timebase_hz / 1000 * ms;
    while now() < end {
        if done() {
            return true;
        }
    }
    done()
}

/// The NVMe drive's model, firmware and RPMB support, from one `IDENTIFY` into `mem` (12 KiB, unused by anything else).
#[cfg(target_arch = "riscv64")]
fn nvme(mem: usize) {
    use lantern_hal::riscv64_flush_for_dma as flush;
    let Some(nvme) = launch::find_nvme() else {
        println!("inventory: nvme: none found");
        return;
    };
    nvme.start_dma();
    let regs = nvme.paddr;
    let (sq, cq, data) = (mem, mem + 0x1000, mem + 0x2000);
    // SAFETY: memory nothing else uses.
    unsafe { core::ptr::write_bytes(mem as *mut u8, 0, 0x3000) };
    flush(mem, 0x3000);
    let stride = 4usize << (r64(regs) >> 32 & 0xf);
    w32(regs + 0x14, 0);
    until(3000, || r32(regs + 0x1c) & 1 == 0);
    w32(regs + 0x24, 15 << 16 | 15);
    for (at, v) in [(0x28, sq), (0x30, cq)] {
        w32(regs + at, v as u32);
        w32(regs + at + 4, (v >> 32) as u32);
    }
    // SAFETY: only orders accesses.
    unsafe { core::arch::asm!("fence iorw, iorw") };
    w32(regs + 0x14, 4 << 20 | 6 << 16 | 1);
    if !until(5000, || r32(regs + 0x1c) & 3 != 0) || r32(regs + 0x1c) & 2 != 0 {
        println!("inventory: nvme: controller not ready, csts={:#x}", r32(regs + 0x1c));
        return;
    }
    w32(sq, 6);
    w32(sq + 24, data as u32);
    w32(sq + 28, (data >> 32) as u32);
    w32(sq + 40, 1);
    flush(sq, 64);
    // SAFETY: as above.
    unsafe { core::arch::asm!("fence iorw, iorw") };
    w32(regs + 0x1000, 1);
    let answered = until(2000, || {
        flush(cq, 64);
        r32(cq + 12) >> 16 & 1 == 1
    });
    flush(data, 4096);
    let status = r32(cq + 12) >> 17;
    w32(regs + 0x1000 + stride, 1);
    w32(regs + 0x14, 0);
    if !answered || status != 0 {
        println!("inventory: nvme: identify failed (answered={answered} status={status:#x})");
        return;
    }
    // SAFETY: the controller's answer, flushed above.
    let id = unsafe { core::slice::from_raw_parts(data as *const u8, 4096) };
    fn text(s: &[u8]) -> &str {
        core::str::from_utf8(s).unwrap_or("?").trim_end()
    }
    let rpmbs = u32::from_le_bytes([id[312], id[313], id[314], id[315]]);
    println!("inventory: nvme: model \"{}\" firmware \"{}\" (serial not printed)", text(&id[24..64]), text(&id[64..72]));
    match rpmbs & 7 {
        0 => println!("inventory: nvme: RPMBS={rpmbs:#010x}: no RPMB"),
        units => println!(
            "inventory: nvme: RPMBS={rpmbs:#010x}: {units} RPMB unit(s), authentication {}, {} x128 KiB each, access size {} x512 B",
            if rpmbs >> 3 & 7 == 0 { "HMAC-SHA256" } else { "other" },
            (rpmbs >> 16 & 0xff) + 1,
            (rpmbs >> 24) + 1
        ),
    }
}

const IOPMPS: [(&str, usize); 9] = [
    ("M2F", 0xf080_0000),
    ("INT0", 0xf081_0000),
    ("INT1", 0xf082_0000),
    ("INT2", 0xf083_0000),
    ("INT3", 0xf084_0000),
    ("F2M", 0xf085_0000),
    ("RISCV", 0xf086_0000),
    ("DMA", 0xf087_0000),
    ("HSDMA", 0xf088_0000),
];

#[cfg(target_arch = "riscv64")]
fn iopmp(name: &str, base: usize) {
    println!("inventory: iopmp {name} at {base:#x}: reading");
    let hwcfg0 = r32(base + 0x8);
    println!(
        "inventory: iopmp {name}: version={:#x} impl={:#x} hwcfg0={hwcfg0:#x} (enabled={}) hwcfg1={:#x} hwcfg2={:#x} entryoffset={:#x}",
        r32(base),
        r32(base + 0x4),
        hwcfg0 >> 31,
        r32(base + 0xc),
        r32(base + 0x10),
        r32(base + 0x14)
    );
    println!(
        "inventory: iopmp {name}: mdlck={:#x} mdlckh={:#x} mdcfglck={:#x} entrylck={:#x} errcfg={:#x} default w={:#x}_{:08x} r={:#x}_{:08x}",
        r32(base + 0x40),
        r32(base + 0x44),
        r32(base + 0x48),
        r32(base + 0x4c),
        r32(base + 0x60),
        r32(base + 0x214),
        r32(base + 0x210),
        r32(base + 0x21c),
        r32(base + 0x218)
    );
}

const EFUSE: usize = 0xf070_2800;
/// Bank number, offset in the fuse block, and whether it may hold a secret (reported only as blank or not).
const BANKS: [(u32, usize, bool); 12] = [
    (0, 0x104, false),
    (1, 0x124, true),
    (2, 0x144, true),
    (6, 0x164, false),
    (7, 0x190, false),
    (8, 0x200, true),
    (9, 0x220, true),
    (10, 0x240, true),
    (11, 0x260, true),
    (3, 0x280, false),
    (4, 0x2a0, false),
    (5, 0x2c0, false),
];

#[cfg(target_arch = "riscv64")]
fn efuse() {
    println!(
        "inventory: efuse: clocks: PMU_AES_CLK_RES_CTRL={:#x} PMUMAIN_ACGR={:#x}",
        r32(0xd428_2868),
        r32(0xd405_1024)
    );
    println!("inventory: efuse: reading status at {:#x}", EFUSE + 0x184);
    let status = r32(EFUSE + 0x184);
    println!("inventory: efuse: status={status:#x} ready={} lock field={:#x}", status >> 1 & 1, status >> 14 & 0x7fff);
    for (bank, offset, secret) in BANKS {
        let mut words = [0u32; 8];
        for (i, w) in words.iter_mut().enumerate() {
            *w = r32(EFUSE + offset + 4 * i);
        }
        let set: u32 = words.iter().map(|w| w.count_ones()).sum();
        match bank {
            _ if secret => println!("inventory: efuse: bank {bank}: {}", if set == 0 { "blank" } else { "NOT blank (contents not printed)" }),
            0 => {
                let byte10 = (words[2] >> 16) as u8;
                println!("inventory: efuse: bank 0: byte 10 = {byte10:#04x}, secure-boot fuse (bit 3) {}", if byte10 & 8 != 0 { "BURNED" } else { "clear" });
            }
            6 => {
                let locks = words[0] & 0xffff;
                let lcs = words[1] & 0xfff;
                let field = |n: u32| (lcs >> (3 * n) & 7).count_ones() >= 2;
                let state = if lcs == 0 {
                    "CM (nothing burned)"
                } else if field(3) {
                    "RMA"
                } else if field(2) {
                    "SP"
                } else if field(1) {
                    "DM"
                } else if field(0) {
                    "CM"
                } else {
                    "unclassifiable"
                };
                println!("inventory: efuse: bank 6: write locks={locks:#06x}, life-cycle word={lcs:#05x}: {state}; words {words:08x?}");
            }
            7 => println!("inventory: efuse: bank 7: {set} bits set (manufacturing data, not printed)"),
            5 => println!("inventory: efuse: bank 5 (anti-rollback): {set} bits set"),
            _ => println!("inventory: efuse: bank {bank}: {}", if set == 0 { "blank" } else { "NOT blank" }),
        }
    }
}

#[cfg(target_arch = "riscv64")]
fn rng() {
    const RNG: usize = 0xf070_3800;
    println!("inventory: rng: reading control at {RNG:#x}");
    println!(
        "inventory: rng: squ_ctrl={:#x} prng_ctrl={:#x} (enabled={} valid={}) trng_ctrl={:#x} (reg_sel={} ldo_pu={}) int_status={:#x}",
        r32(RNG + 0x44),
        r32(RNG + 0xc0),
        r32(RNG + 0xc0) & 1,
        r32(RNG + 0xc0) >> 31,
        r32(RNG + 0xd0),
        r32(RNG + 0xd0) >> 4 & 1,
        r32(RNG + 0xd0) >> 6 & 1,
        r32(RNG + 0xa4)
    );
    let words = [r32(RNG + 0xc4), r32(RNG + 0xc4), r32(RNG + 0xc4), r32(RNG + 0xc4)];
    println!("inventory: rng: four reads of the output register: {words:08x?}");
}

/// Whether anything is writing to the real-time cores' memory: a checksum of each region, two seconds apart.
#[cfg(target_arch = "riscv64")]
fn esos() {
    const REGIONS: [(&str, usize); 4] = [
        ("rcpu0_pwr", 0x1_0020_0000),
        ("rcpu0_heap", 0x1_0040_0000),
        ("rcpu1_runtime", 0x1_0080_0000),
        ("rcpu1_heap", 0x1_00a0_0000),
    ];
    let sum = |base: usize| {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for at in (base..base + 0x20_0000).step_by(8) {
            h = (h ^ r64(at)).wrapping_mul(0x100_0000_01b3);
        }
        h
    };
    for (name, base) in REGIONS {
        println!("inventory: esos: {name} at {base:#x}: reading");
        let first = sum(base);
        let start = now();
        while now() - start < platform::get().timebase_hz * 2 {}
        let second = sum(base);
        println!(
            "inventory: esos: {name}: {} ({first:#x})",
            if first == second { "unchanged over 2 s" } else { "CHANGED over 2 s: something is running" }
        );
    }
}

#[cfg(target_arch = "riscv64")]
#[unsafe(no_mangle)]
extern "C" fn boot_main(hartid: usize, dtb: usize) -> ! {
    println!();
    #[cfg(not(feature = "inventory-writes"))]
    println!("LanternOS lantern-boot-k3-inventory -- the K3's security state, read-only (RFC-0041)");
    #[cfg(feature = "inventory-writes")]
    println!("LanternOS lantern-boot-k3-inventory -- the K3's security state, with the second probe's writes (RFC-0041)");
    // SAFETY: first thing, with the hart and device tree the firmware passed.
    unsafe { platform::discover(hartid, dtb) };
    unsafe extern "C" {
        fn inventory_trap_entry();
    }
    // SAFETY: points traps at `inventory_trap`, which never returns; nothing else here takes traps.
    unsafe { core::arch::asm!("csrw stvec, {}", in(reg) inventory_trap_entry as *const () as usize) };

    #[cfg(feature = "inventory-writes")]
    writes::run();
    // 12 KiB at the top of general memory, which nothing in this image uses.
    nvme(pmm::general_memory_end() - 0x10_0000);
    for (name, base) in &IOPMPS[..8] {
        iopmp(name, *base);
    }
    efuse();
    rng();
    esos();
    iopmp(IOPMPS[8].0, IOPMPS[8].1);
    println!("inventory: done");
    loop {
        core::hint::spin_loop();
    }
}

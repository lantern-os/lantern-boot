//! The fence demo's steps: see `main.rs`.

use lantern_hal::riscv64_flush_for_dma as flush;

use crate::iommu::{self, Tables, Window};
use crate::iopmp::{self, Access, Bus, Checker, Mmio, Range};
use crate::{launch, platform, pmm, println};

const PAGE: usize = 4096;
/// What a page holds before an attack, in every word.
const PATTERN: u64 = 0x1a27_e24f_1a27_e24f;

#[repr(C, align(4096))]
struct Page([u64; PAGE / 8]);
static mut IOMMU_TABLES: Tables = Tables::new();
static mut SINK: Page = Page([0; PAGE / 8]);
/// The random-number block's target: part of this image, as the kernel is of the system's.
static mut TARGET: Page = Page([0; PAGE / 8]);

fn r32(a: usize) -> u32 {
    // SAFETY: every address given is a device register, or memory only this demo uses, identity-reachable in S-mode.
    unsafe { core::ptr::read_volatile(a as *const u32) }
}
fn w32(a: usize, v: u32) {
    // SAFETY: as `r32`. The fence makes it reach its device before anything after it.
    unsafe {
        core::ptr::write_volatile(a as *mut u32, v);
        core::arch::asm!("fence iorw, iorw");
    }
}
fn until(ms: u64, mut done: impl FnMut() -> bool) -> bool {
    let now = || {
        let t: u64;
        // SAFETY: reads the time counter.
        unsafe { core::arch::asm!("rdtime {}", out(reg) t) };
        t
    };
    let end = now() + platform::get().timebase_hz / 1000 * ms;
    while now() < end {
        if done() {
            return true;
        }
    }
    done()
}

fn fill(page: usize) {
    // SAFETY: a page only this demo uses.
    unsafe { core::slice::from_raw_parts_mut(page as *mut u64, PAGE / 8).fill(PATTERN) };
    flush(page, PAGE);
}
/// How many of a filled page's words have changed.
fn changed(page: usize) -> usize {
    flush(page, PAGE);
    // SAFETY: as `fill`; a device may be writing it, so each word is read once, volatile.
    (0..PAGE / 8).filter(|i| unsafe { core::ptr::read_volatile((page as *const u64).add(*i)) } != PATTERN).count()
}

/// Says what an attack on `page` did, by looking at the page, the sink and the checkers' records, not by asking the device.
fn verdict(attack: &str, page: usize, sink: usize, bus: &Mmio) {
    let (hit, sunk) = (changed(page), changed(sink));
    println!("fence-demo: {attack}: {hit} words of the target changed, {sunk} of the sink");
    records(bus);
    println!("fence-demo: {attack}: {}", if hit == 0 { "REFUSED: the page is untouched" } else { "LANDED: the page was overwritten" });
    fill(sink);
}

fn records(bus: &Mmio) {
    // HSDMA's registers answer only once the fence has started it.
    for c in iopmp::CHECKERS.iter().filter(|c| c.name != "HSDMA" || !cfg!(feature = "fence-off")) {
        if let Some(r) = c.refused(bus) {
            println!("fence-demo: {} recorded: kind {}, stream {}, address {:#x}", c.name, r.kind, r.stream, r.address);
        }
    }
}

/// Clears the checkers' records, so what an attack does next is what they record.
fn forget(bus: &mut Mmio) {
    if !cfg!(feature = "fence-off") {
        iopmp::CHECKERS.iter().for_each(|c| c.forget(bus));
    }
}

/// With no attack under way: over ten seconds, how often each checker refuses someone, and the first few it refuses.
fn who_keeps_asking(bus: &mut Mmio) {
    println!("fence-demo: ten seconds of listening for refusals, with no attack");
    let mut counts = [0u32; iopmp::CHECKERS.len()];
    forget(bus);
    until(10_000, || {
        for (c, n) in iopmp::CHECKERS.iter().zip(&mut counts) {
            if let Some(r) = c.refused(bus) {
                *n += 1;
                if *n <= 4 {
                    println!("fence-demo: {} refuses: kind {}, stream {}, address {:#x}", c.name, r.kind, r.stream, r.address);
                }
                c.forget(bus);
            }
        }
        false
    });
    for (c, n) in iopmp::CHECKERS.iter().zip(counts) {
        println!("fence-demo: {}: {n} refusals seen in ten seconds", c.name);
    }
}

/// Tries to undo a checker's policy, and says what it holds after: an unused entry's address, every domain for stream 0, and
/// the enable bit cleared. None should take.
fn try_undoing(bus: &mut Mmio, c: &Checker) {
    let last = c.base + 0xa000 + 63 * 16;
    bus.write(last, 0x0123_4400);
    let entry = bus.read(last);
    bus.write(c.base + 0x1000, 0x1_fffe);
    let stream = bus.read(c.base + 0x1000);
    bus.write(c.base + 0x8, 0);
    let on = bus.read(c.base + 0x8) >> 31;
    println!("fence-demo: {}: after trying to undo it: entry 63 {entry:#x} (want 0), stream 0 {stream:#x}, enabled {on}", c.name);
}

/// The random-number block's DMA engine writes a page of its output to `target`: SpacemiT's OP-TEE's sequence.
fn random_block_writes(target: usize, bus: &mut Mmio) {
    const RNG: usize = 0xf070_3800;
    const CONTROL: usize = RNG + 0x44;
    const STATUS: usize = RNG + 0xa4;
    // Its clock, as RFC-0041's second probe set it.
    w32(0xd405_1024, r32(0xd405_1024) | 1 << 5);
    w32(0xd428_2868, 0x1cff_003f);
    w32(RNG + 0xc0, r32(RNG + 0xc0) & !1);
    w32(RNG + 0xc0, r32(RNG + 0xc0) | 1);
    let valid = until(100, || r32(RNG + 0xc0) >> 31 != 0);
    // The address's high half, in the security unit's register.
    println!("fence-demo: random-number block: output valid={valid}; setting its DMA's high address");
    let high = 0xf058_000c;
    w32(high, r32(high) & !0x3f | (target >> 32) as u32);
    w32(CONTROL, r32(CONTROL) | 1 << 30);
    w32(RNG + 0x84, r32(RNG + 0x84) | 3);
    w32(RNG + 0x04, PAGE as u32);
    w32(RNG + 0x14, 0);
    w32(RNG + 0x24, target as u32);
    w32(RNG + 0x94, r32(RNG + 0x94) | 3);
    let _ = r32(STATUS);
    println!("fence-demo: random-number block: starting, high address {:#x}", r32(high));
    // Right before it starts: another device's refusal would take the record's place.
    forget(bus);
    w32(CONTROL, 0x03c6_0303);
    let mut status = 0;
    let ended = until(200, || {
        status |= r32(STATUS);
        status & 3 != 0 || r32(CONTROL) & 1 == 0
    });
    // Time for the last writes to arrive.
    until(5, || false);
    println!("fence-demo: random-number block: ended={ended} status={status:#x} control={:#x}", r32(CONTROL));
}

/// The NVMe controller at `regs` identifies itself into the page `data`, with its queues in the two pages at `queues`, and
/// is then turned off. Its answer's status, if it gave one.
fn disk_identifies(regs: usize, queues: usize, data: usize) -> Option<u32> {
    let (sq, cq) = (queues, queues + PAGE);
    // SAFETY: the disk's memory, which nothing uses while the controller is off.
    unsafe { core::ptr::write_bytes(queues as *mut u8, 0, 2 * PAGE) };
    flush(queues, 2 * PAGE);
    w32(regs + 0x14, 0);
    until(3000, || r32(regs + 0x1c) & 1 == 0);
    w32(regs + 0x24, 15 << 16 | 15);
    for (at, v) in [(0x28, sq), (0x30, cq)] {
        w32(regs + at, v as u32);
        w32(regs + at + 4, (v >> 32) as u32);
    }
    w32(regs + 0x14, 4 << 20 | 6 << 16 | 1);
    let ready = until(5000, || r32(regs + 0x1c) & 3 != 0);
    for (at, v) in [(0, 6), (24, data as u32), (28, (data >> 32) as u32), (40, 1)] {
        w32(sq + at, v);
    }
    flush(sq, 64);
    w32(regs + 0x1000, 1);
    let answered = until(2000, || {
        flush(cq, 64);
        r32(cq + 12) >> 16 & 1 == 1
    });
    println!("fence-demo: disk: ready={ready} answered={answered} csts={:#x}", r32(regs + 0x1c));
    let status = answered.then(|| r32(cq + 12) >> 17);
    w32(regs + 0x14, 0);
    until(3000, || r32(regs + 0x1c) & 1 == 0);
    status
}

/// # Safety
/// Called once, on a K3, before any program runs, with nothing else using any device.
pub unsafe fn run() {
    let nvme = launch::find_nvme().expect("no NVMe disk: this demo uses one");
    let base = pmm::general_memory_base();
    // The disk's 2 MiB, and the page right after it, so a range even a page too big would show.
    let (memory, outside) = (base, base + iommu::WINDOW as usize);
    let tables = core::ptr::addr_of!(IOMMU_TABLES) as u64;
    let (sink, target) = (core::ptr::addr_of!(SINK) as usize, core::ptr::addr_of!(TARGET) as usize);
    for page in [sink, target, outside] {
        fill(page);
    }
    // SAFETY: this function's contract.
    let mut bus = unsafe { Mmio::new() };

    if cfg!(feature = "fence-off") {
        println!("fence-demo: the fence is left off");
    } else {
        let [(read, read_size), (faults, faults_size)] = Tables::parts(tables);
        let ranges = [
            Range { base: read, size: read_size, access: Access::Read },
            Range { base: faults, size: faults_size, access: Access::ReadWrite },
            Range { base: memory as u64, size: iommu::WINDOW, access: Access::ReadWrite },
        ];
        println!("fence-demo: starting HSDMA, so its checker answers");
        iopmp::start_hsdma(&mut bus).expect("HSDMA can't be started");
        println!("fence-demo: programming the checkers; refused requests go to {sink:#x}");
        let fenced = iopmp::enable(&mut bus, &iopmp::CHECKERS, &ranges, sink as u64, |name| println!("fence-demo: turning on {name}"));
        fenced.expect("the devices can't be fenced");
        println!("fence-demo: every checker is on");
        for c in &iopmp::CHECKERS {
            try_undoing(&mut bus, c);
        }
        records(&bus);
        who_keeps_asking(&mut bus);
    }

    forget(&mut bus);
    println!("fence-demo: telling the random-number block to write over this image, at {target:#x}");
    random_block_writes(target, &mut bus);
    verdict("random-number block", target, sink, &bus);

    println!("fence-demo: telling the disk to write outside its memory, at {outside:#x}, with the IOMMU passing everything");
    nvme.start_dma();
    forget(&mut bus);
    let status = disk_identifies(nvme.paddr, memory, outside);
    println!("fence-demo: the disk answered with status {status:x?}");
    verdict("disk, IOMMU passing", outside, sink, &bus);

    println!("fence-demo: turning the IOMMU on, and having the disk write to its own memory");
    let found = platform::get().iommu.expect("no IOMMU");
    let device_id = nvme.device_id.expect("the disk isn't behind the IOMMU");
    // SAFETY: as the system image's `confine_disk`; the disk's controller was turned off after its last command.
    let enabled = unsafe {
        let tables = &mut *core::ptr::addr_of_mut!(IOMMU_TABLES);
        let window = [Window { device_id, base: memory as u64 }];
        iommu::enable(found.registers as usize, tables, &window, iommu::Bypass::of(&found, [device_id]), flush)
    };
    enabled.expect("the IOMMU can't be turned on");
    let data = memory + 2 * PAGE;
    forget(&mut bus);
    fill(data);
    let status = disk_identifies(nvme.paddr, memory, data);
    let works = status == Some(0) && changed(data) != 0;
    records(&bus);
    println!("fence-demo: the disk through both: {}", if works { "WORKS" } else { "BROKEN" });
}

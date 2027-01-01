//! [RFC-0041](../../lantern-rfcs/rfcs/0041-root-of-trust-on-the-k3.md) step 2's timing jitter: one of the three sources
//! behind the system's randomness (`rng-driver/src/lib.rs`).
//!
//! Boot samples it, not the driver, because no program can read a clock without a `Deadline`
//! ([ADR-0033](../../lantern-rfcs/adr/0033-deadlines-and-a-capability-clock.md)). Opening the cycle counter to the driver
//! would open it to every program.
//!
//! Each sample is the low byte of how long a few memory accesses took, with the line pushed out to memory first where the
//! machine can. That depends on the memory's refresh, the caches and the other cores. The driver tests the samples, and
//! refuses to serve if they're too regular.

/// `lantern_rng::JITTER_BYTES`.
pub const SAMPLES: usize = 4096;

const LINES: usize = 64;
const LINE: usize = 64;

#[repr(C, align(64))]
struct Scratch([u8; LINES * LINE]);

/// Fills `out`, and returns which counter it used.
pub fn sample(out: &mut [u8; SAMPLES]) -> &'static str {
    // The timer is hundreds of times coarser, so a sample on it covers more accesses.
    let (counter, accesses, name): (fn() -> u64, _, _) =
        if cycle_counts() { (cycle, 4, "cycle counter") } else { (time, 64, "timer") };
    let mut scratch = Scratch([0; LINES * LINE]);
    let base = scratch.0.as_mut_ptr();
    let mut at = 0usize;
    let mut before = counter();
    for slot in out.iter_mut() {
        for _ in 0..accesses {
            // Where to go next depends on the timing so far.
            at = (at.wrapping_mul(5) + 1 + before as usize) % LINES;
            // SAFETY: inside `scratch`, which nothing else uses.
            unsafe {
                let line = base.add(at * LINE);
                lantern_hal::riscv64_flush_for_dma(line as usize, LINE);
                line.write_volatile(line.read_volatile().wrapping_add(1));
            }
        }
        let now = counter();
        *slot = now.wrapping_sub(before) as u8;
        before = now;
    }
    name
}

fn time() -> u64 {
    let t: u64;
    // SAFETY: reads a counter.
    unsafe { core::arch::asm!("csrr {}, time", out(reg) t, options(nomem, nostack)) };
    t
}

fn cycle() -> u64 {
    let c: u64;
    // SAFETY: reads a counter, which `cycle_counts` found readable.
    unsafe { core::arch::asm!("csrr {}, cycle", out(reg) c, options(nomem, nostack)) };
    c
}

/// Whether S-mode can read the cycle counter, and it's running. Firmware may leave it closed, and then reading it traps,
/// so the first read has a trap vector of its own that only carries on.
fn cycle_counts() -> bool {
    let mut value: u64 = 0;
    // SAFETY: interrupts are off in boot, so only the read can trap. Then the hart goes to `2:` in S-mode, with `value`
    // unchanged, which is where it goes anyway. `stvec` and `sstatus` are put back; nothing in boot relies on `sepc`,
    // `scause` or `stval`.
    unsafe {
        core::arch::asm!(
            "csrr {status}, sstatus",
            "la {vector}, 2f",
            "csrrw {vector}, stvec, {vector}",
            "csrr {value}, cycle",
            ".balign 4",
            "2:",
            "csrw stvec, {vector}",
            "csrw sstatus, {status}",
            status = out(reg) _,
            vector = out(reg) _,
            value = inout(reg) value,
            options(nostack)
        );
    }
    value != 0 && {
        let first = cycle();
        (0..1000).any(|_| cycle() != first)
    }
}

//! RFC-0041's second probe: can S-mode program an IOPMP checker, and does the random-number block produce data, on the
//! vendor's path and on the one the vendor turns off? Every write here is undone by a reset; none touches a fuse.

use super::{r32, until};
use crate::println;

fn w32(a: usize, v: u32) {
    // SAFETY: only an entry of a checker that is off, and the random-number block's clock and control registers, all
    // identity-reachable in boot's S-mode; a reset restores each.
    unsafe { core::ptr::write_volatile(a as *mut u32, v) }
}

pub fn run() {
    println!("writes: the second probe (RFC-0041): only writes a reset undoes");
    for (name, base) in [("INT1", 0xf082_0000usize), ("INT3", 0xf084_0000)] {
        iopmp_entry(name, base);
    }
    rng();
    println!("writes: done");
}

/// Entry 0's address register, at the entry array (`0xa000`), written and read back, then restored. The checker must be off
/// and its entries unlocked, so the entry has no effect.
fn iopmp_entry(name: &str, base: usize) {
    let hwcfg0 = r32(base + 0x8);
    let entrylck = r32(base + 0x4c);
    if hwcfg0 >> 31 != 0 || entrylck & 1 != 0 || entrylck >> 1 != 0 {
        println!("writes: iopmp {name}: skipped (hwcfg0={hwcfg0:#x} entrylck={entrylck:#x})");
        return;
    }
    let addr = base + 0xa000;
    let (old, old_cfg) = (r32(addr), r32(addr + 8));
    w32(addr, 0x0123_4560);
    let back = r32(addr);
    w32(addr, old);
    let restored = r32(addr);
    println!(
        "writes: iopmp {name}: entry 0 address was {old:#x} (cfg {old_cfg:#x}); wrote 0x1234560, read {back:#x}, restored {restored:#x}: {}",
        if back == 0x0123_4560 { "S-mode CAN program it" } else if back == old { "the write was ignored" } else { "partly written (WARL)" }
    );
}

const RNG: usize = 0xf070_3800;
const SQU_CTRL: usize = RNG + 0x44;
const PRNG_CTRL: usize = RNG + 0xc0;
const DATA: usize = RNG + 0xc4;
const TRNG_CTRL: usize = RNG + 0xd0;
const FIFO_CLR: u32 = 1 << 30;
const VALID: u32 = 1 << 31;
const EN: u32 = 1 << 0;
const REG_SEL: u32 = 1 << 4;
const LDO_PU: u32 = 1 << 6;

fn rng() {
    // SpacemiT OP-TEE's `te200_updates`: the clock gate in PMUMAIN_ACGR, and the AES/WTM clock-and-reset register's
    // whole "golden" value.
    let (acgr, aes) = (0xd405_1024, 0xd428_2868);
    println!("writes: rng: clocks before: ACGR={:#x} AES={:#x}", r32(acgr), r32(aes));
    w32(acgr, r32(acgr) | 1 << 5);
    w32(aes, 0x1cff_003f);
    println!("writes: rng: clocks after: ACGR={:#x} AES={:#x}", r32(acgr), r32(aes));

    println!("writes: rng: the vendor's path (REG_SEL and LDO_PU clear)");
    w32(TRNG_CTRL, r32(TRNG_CTRL) & !(REG_SEL | LDO_PU));
    start();
    sample("vendor");

    println!("writes: rng: the other path (LDO_PU, then REG_SEL, set)");
    w32(TRNG_CTRL, r32(TRNG_CTRL) | LDO_PU);
    until(5, || false);
    w32(TRNG_CTRL, r32(TRNG_CTRL) | REG_SEL);
    start();
    sample("other");
}

/// The vendor's start: FIFO cleared, the generator off then on, then up to 100 ms for its output to be valid.
fn start() {
    w32(SQU_CTRL, r32(SQU_CTRL) | FIFO_CLR);
    w32(PRNG_CTRL, r32(PRNG_CTRL) & !EN);
    w32(PRNG_CTRL, r32(PRNG_CTRL) | EN);
    let valid = until(100, || r32(PRNG_CTRL) & VALID != 0);
    println!(
        "writes: rng: trng_ctrl={:#x} prng_ctrl={:#x} squ_ctrl={:#x}: {}",
        r32(TRNG_CTRL),
        r32(PRNG_CTRL),
        r32(SQU_CTRL),
        if valid { "valid" } else { "NOT valid after 100 ms" }
    );
}

/// 4,096 words, each after clearing the FIFO as the vendor's driver does: how many bits are set, how many words repeat the
/// one before, the longest such run, and how many distinct low bytes appear (a good source gives about half, almost none,
/// 1, and all 256).
fn sample(path: &str) {
    const N: usize = 4096;
    let (mut ones, mut repeats, mut run, mut longest, mut last) = (0u32, 0u32, 1u32, 1u32, None);
    let mut seen = [false; 256];
    let mut first = [0u32; 6];
    for i in 0..N {
        w32(SQU_CTRL, r32(SQU_CTRL) | FIFO_CLR);
        let w = r32(DATA);
        if i < first.len() {
            first[i] = w;
        }
        ones += w.count_ones();
        seen[(w & 0xff) as usize] = true;
        if last == Some(w) {
            repeats += 1;
            run += 1;
            longest = longest.max(run);
        } else {
            run = 1;
        }
        last = Some(w);
    }
    let distinct = seen.iter().filter(|&&s| s).count();
    println!("writes: rng: {path}: first words {first:08x?}");
    println!(
        "writes: rng: {path}: {N} words: {ones} of {} bits set ({}.{:02}%), {repeats} repeats of the word before, longest run {longest}, {distinct} of 256 low bytes",
        N * 32,
        ones as usize * 100 / (N * 32),
        ones as usize * 10000 / (N * 32) % 100
    );
}

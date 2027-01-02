//! `lantern-k3-rng` — [RFC-0041](../../lantern-rfcs/rfcs/0041-root-of-trust-on-the-k3.md) step 2's driver for the SpacemiT
//! K3's random-number generator, in `rng-driver`'s place on that machine.
//!
//! **The hardware isn't trusted alone.** SpacemiT's driver runs the block as a PRNG, what seeds it is unknown, and its raw
//! noise can't be reached from S-mode, so the health tests see only its output. It's one of three sources
//! (`src/lib.rs`).
//!
//! **It never uses the block's DMA engine**, but it holds the page that could start it. So boot gives it the page only
//! when the fence (`lantern-boot/src/iopmp.rs`) keeps the security engine's path away from memory. Boot also turns the
//! block's clock on, since the clock's registers belong to the whole chip.

#![no_std]
#![no_main]
#![forbid(unsafe_op_in_unsafe_fn)]

mod service;

/// The page at `0xf070_3000`; the block's registers start at `0x800` in it.
const RNG: usize = 0x9500_0800;
const SQU_CTRL: usize = RNG + 0x44;
const PRNG_CTRL: usize = RNG + 0xc0;
const DATA: usize = RNG + 0xc4;
const TRNG_CTRL: usize = RNG + 0xd0;
const FIFO_CLR: u32 = 1 << 30;
const VALID: u32 = 1 << 31;
const EN: u32 = 1 << 0;
const REG_SEL: u32 = 1 << 4;
const LDO_PU: u32 = 1 << 6;
/// Reads before the block counts as stuck. On the board a new word came about one read in four, at worst after 232.
const TRIES: usize = 100_000;
/// This driver's one step that can fail: the block never said its output was valid.
const NOT_VALID: usize = 1;

fn r32(a: usize) -> u32 {
    // SAFETY: only this file's register addresses, in the device page boot mapped for this program.
    unsafe { core::ptr::read_volatile(a as *const u32) }
}

fn w32(a: usize, v: u32) {
    // SAFETY: as `r32`.
    unsafe { core::ptr::write_volatile(a as *mut u32, v) }
}

struct K3 {
    last: Option<u32>,
}

impl K3 {
    /// SpacemiT's OP-TEE's start-up sequence, without the clock.
    fn start() -> Result<Self, usize> {
        w32(TRNG_CTRL, r32(TRNG_CTRL) & !(REG_SEL | LDO_PU));
        w32(SQU_CTRL, r32(SQU_CTRL) | FIFO_CLR);
        w32(PRNG_CTRL, r32(PRNG_CTRL) & !EN);
        w32(PRNG_CTRL, r32(PRNG_CTRL) | EN);
        if !(0..TRIES).any(|_| r32(PRNG_CTRL) & VALID != 0) {
            return Err(NOT_VALID);
        }
        Ok(Self { last: None })
    }
}

impl service::Source for K3 {
    fn fill(&mut self, out: &mut [u8]) -> Option<()> {
        for chunk in out.chunks_mut(4) {
            let word = lantern_rng::fresh_word(&mut self.last, TRIES, || {
                w32(SQU_CTRL, r32(SQU_CTRL) | FIFO_CLR);
                r32(DATA)
            })?;
            chunk.copy_from_slice(&word.to_le_bytes()[..chunk.len()]);
        }
        Some(())
    }
}

lantern_abi::entry!(run);

fn run(_arg0: usize) -> ! {
    service::run(K3::start())
}

//! `lantern-boot-jitter-probe` — how random the timing jitter is
//! ([RFC-0041](../../../lantern-rfcs/rfcs/0041-root-of-trust-on-the-k3.md) step 2), measured with the system's own sampler
//! (`../jitter.rs`) at several numbers of memory accesses a sample.
//!
//! On the K3, one start in eight failed the jitter's health test. A sample covered 4 accesses then, and the half bit the test
//! assumed had never been measured. This image's figures are why it's now 128, and the test assumes a whole bit. Each round is one start's worth of samples, and the settings take turns, so a change over time reaches all alike.
//! For each setting it prints, over every round: how common the commonest value was, the worst 512-sample window as the
//! health test counts it, the longest run, how often a sample could be guessed from the one before, and how many rounds
//! would fail the test today. It also prints a few rounds' samples whole, to study on another machine: they're used for
//! nothing else. It writes to no device but the console.
#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
#![forbid(unsafe_op_in_unsafe_fn)]
// The tests use the figures, not the program around them.
#![cfg_attr(test, allow(dead_code))]

#[path = "../fdt.rs"]
mod fdt;
#[path = "../platform.rs"]
mod platform;
#[cfg(target_arch = "riscv64")]
#[path = "../entry.rs"]
mod entry;
#[cfg(target_arch = "riscv64")]
#[path = "../pmm.rs"]
#[allow(dead_code)]
mod pmm;
#[cfg(target_arch = "riscv64")]
#[path = "../uart.rs"]
mod uart;
#[cfg(target_arch = "riscv64")]
#[path = "../jitter.rs"]
#[allow(dead_code)] // `sample` is the system's; this calls what it's made of
mod jitter;

/// `rng-driver/src/lib.rs`'s `Health::jitter`, as it is today.
const RUN_CUTOFF: usize = 31;
const WINDOW: usize = 512;
const WINDOW_CUTOFF: usize = 325;

/// One setting, over every round so far.
#[derive(Clone, Copy)]
struct Tally {
    rounds: usize,
    failed: usize,
    commonest: [u16; ROUNDS],
    worst_window: usize,
    longest_run: usize,
    /// Samples guessed right, and guessed at all, from the sample before: see `guessed`.
    guessed: (usize, usize),
}

const ROUNDS: usize = 96;

impl Tally {
    const NEW: Self = Self { rounds: 0, failed: 0, commonest: [0; ROUNDS], worst_window: 0, longest_run: 0, guessed: (0, 0) };

    fn add(&mut self, samples: &[u8], table: &mut Table) {
        let (window, run) = (worst_window(samples), longest_run(samples));
        self.commonest[self.rounds] = commonest(samples);
        self.rounds += 1;
        self.failed += usize::from(window >= WINDOW_CUTOFF || run >= RUN_CUTOFF);
        self.worst_window = self.worst_window.max(window);
        self.longest_run = self.longest_run.max(run);
        let (right, all) = guessed(samples, table);
        self.guessed = (self.guessed.0 + right, self.guessed.1 + all);
    }
}

fn commonest(samples: &[u8]) -> u16 {
    let mut counts = [0u16; 256];
    samples.iter().for_each(|&s| counts[s as usize] += 1);
    counts.into_iter().max().unwrap_or(0)
}

/// The most times a window's first sample appears in it (SP 800-90B §4.4.2).
fn worst_window(samples: &[u8]) -> usize {
    samples.chunks(WINDOW).map(|w| w.iter().filter(|&&s| s == w[0]).count()).max().unwrap_or(0)
}

fn longest_run(samples: &[u8]) -> usize {
    let (mut longest, mut run, mut last) = (0, 0, None);
    for &s in samples {
        run = if last == Some(s) { run + 1 } else { 1 };
        last = Some(s);
        longest = longest.max(run);
    }
    longest
}

type Table = [[u16; 256]; 256];

/// Learns from the first half which value most often follows each, then guesses the second half with that. Returns how many it
/// got right, and how many it guessed. A source that isn't just lopsided but follows a pattern shows here.
fn guessed(samples: &[u8], table: &mut Table) -> (usize, usize) {
    table.iter_mut().for_each(|row| row.fill(0));
    let (learn, test) = samples.split_at(samples.len() / 2);
    learn.windows(2).for_each(|w| table[w[0] as usize][w[1] as usize] += 1);
    let mut best = [0u8; 256];
    for (b, row) in best.iter_mut().zip(table.iter()) {
        *b = (0..256).max_by_key(|&i| row[i]).unwrap_or(0) as u8;
    }
    (test.windows(2).filter(|w| best[w[0] as usize] == w[1]).count(), test.len() - 1)
}

#[cfg(target_arch = "riscv64")]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    use core::fmt::Write;
    let _ = writeln!(uart::Uart, "PANIC: {info}");
    loop {
        core::hint::spin_loop();
    }
}

#[cfg(target_arch = "riscv64")]
#[unsafe(no_mangle)]
extern "C" fn boot_main(hartid: usize, dtb: usize) -> ! {
    use core::fmt::Write;
    use jitter::SAMPLES;
    const SETTINGS: [usize; 6] = [4, 8, 16, 32, 64, 128];
    /// Rounds printed whole, for each setting.
    const WHOLE: [usize; 2] = [0, ROUNDS / 2];
    static mut TALLIES: [Tally; SETTINGS.len()] = [Tally::NEW; SETTINGS.len()];
    static mut TABLE: Table = [[0; 256]; 256];

    println!();
    println!("LanternOS lantern-boot-jitter-probe -- how random the timing jitter is (RFC-0041 step 2)");
    // SAFETY: first thing, with the hart and device tree the firmware passed.
    unsafe { platform::discover(hartid, dtb) };
    // SAFETY: this function runs once, on the only hart, and is all that uses them.
    let (tallies, table) = unsafe { (&mut *core::ptr::addr_of_mut!(TALLIES), &mut *core::ptr::addr_of_mut!(TABLE)) };
    let (counter, accesses, name) = jitter::source();
    println!("jitter-probe: the {name}; the system uses {accesses} accesses a sample; {ROUNDS} rounds of {SAMPLES} samples for each setting");
    let mut samples = [0u8; SAMPLES];
    for round in 0..ROUNDS {
        for (setting, tally) in SETTINGS.into_iter().zip(tallies.iter_mut()) {
            jitter::fill(&mut samples, counter, setting);
            tally.add(&samples, table);
            if WHOLE.contains(&round) {
                for (i, line) in samples.chunks(64).enumerate() {
                    let _ = write!(uart::Uart, "raw {setting} {round} {i:02} ");
                    line.iter().for_each(|b| {
                        let _ = write!(uart::Uart, "{b:02x}");
                    });
                    println!();
                }
            }
        }
        if round % 16 == 15 {
            println!("jitter-probe: {} of {ROUNDS} rounds", round + 1);
        }
    }
    for (setting, t) in SETTINGS.into_iter().zip(tallies.iter_mut()) {
        t.commonest.sort_unstable();
        println!(
            "jitter-probe: {setting} accesses: commonest value min {} median {} max {} of {SAMPLES}; worst window {} of {WINDOW}; longest run {}; guessed {} of {}; {} of {} rounds would fail today's test",
            t.commonest[0],
            t.commonest[ROUNDS / 2],
            t.commonest[ROUNDS - 1],
            t.worst_window,
            t.longest_run,
            t.guessed.0,
            t.guessed.1,
            t.failed,
            t.rounds
        );
    }
    println!("jitter-probe: done");
    loop {
        core::hint::spin_loop();
    }
}

#[cfg(test)]
fn main() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_figure_on_samples_whose_answer_is_known() {
        let mut samples = [1u8; 1024];
        assert_eq!((commonest(&samples), worst_window(&samples), longest_run(&samples)), (1024, 512, 1024));
        samples.iter_mut().skip(1).step_by(2).for_each(|s| *s = 2);
        assert_eq!((commonest(&samples), worst_window(&samples), longest_run(&samples)), (512, 256, 1));
        // Alternating is balanced, and wholly predictable.
        let mut table = Box::new([[0u16; 256]; 256]);
        assert_eq!(guessed(&samples, &mut table), (511, 511));
        let mut x = 1u32;
        let noise: Vec<u8> = (0..4096)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x >> 11) as u8
            })
            .collect();
        let (right, all) = guessed(&noise, &mut table);
        assert!(right * 50 < all, "{right} of {all}");
    }
}

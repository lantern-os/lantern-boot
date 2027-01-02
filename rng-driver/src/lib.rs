//! The generator behind [RFC-0041](../../lantern-rfcs/rfcs/0041-root-of-trust-on-the-k3.md) step 2, with no syscalls in
//! it, so it can be tested on a host: health tests on each source, and a ChaCha20 generator keyed from all of them.
//! `src/service.rs` is the program around it.
//!
//! No source is trusted alone. The key is BLAKE3 over the hardware's bytes, timing jitter that boot sampled, and a seed
//! kept on the disk, so the output is unpredictable while any one of them is.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use zeroize::Zeroize;

/// What a source is tested over at start-up, and all of which is mixed in: SP 800-90B asks for at least 1,024 samples.
pub const START_BYTES: usize = 1024;
/// Boot's page of jitter: one sample a byte.
pub const JITTER_BYTES: usize = 4096;
/// Hardware bytes mixed in before every output.
pub const FRESH_BYTES: usize = 32;
/// What one call returns (`lantern_abi::net::random`).
pub const OUTPUT_BYTES: usize = 24;

/// A source failed a health test: it is stuck, or far more predictable than assumed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Unhealthy {
    /// The same sample too many times in a row (SP 800-90B §4.4.1).
    Repeated,
    /// One sample too common in a window (SP 800-90B §4.4.2).
    Lopsided,
}

/// SP 800-90B's two continuous health tests, on byte samples. The cutoffs are for a false alarm about once in 2^30 tests,
/// given the least entropy a sample is assumed to hold.
pub struct Health {
    repeat_cutoff: u16,
    window_cutoff: u16,
    last: Option<u8>,
    run: u16,
    window_first: u8,
    window_seen: u16,
    window_count: u16,
}

const WINDOW: u16 = 512;

impl Health {
    const fn new(repeat_cutoff: u16, window_cutoff: u16) -> Self {
        Self { repeat_cutoff, window_cutoff, last: None, run: 0, window_first: 0, window_seen: 0, window_count: 0 }
    }

    /// For a hardware generator's output: at least 4 bits a byte.
    pub const fn hardware() -> Self {
        Self::new(9, 71)
    }

    /// For timing jitter: at least one bit a sample. On the K3 the worst of 288 rounds held about five (`../../src/jitter.rs`).
    pub const fn jitter() -> Self {
        Self::new(31, 325)
    }

    pub fn check(&mut self, samples: &[u8]) -> Result<(), Unhealthy> {
        samples.iter().try_for_each(|&s| self.sample(s))
    }

    fn sample(&mut self, s: u8) -> Result<(), Unhealthy> {
        self.run = if self.last == Some(s) { self.run.saturating_add(1) } else { 1 };
        self.last = Some(s);
        if self.run >= self.repeat_cutoff {
            return Err(Unhealthy::Repeated);
        }
        if self.window_seen == 0 {
            self.window_first = s;
            self.window_count = 0;
        }
        self.window_count += u16::from(s == self.window_first);
        self.window_seen = (self.window_seen + 1) % WINDOW;
        if self.window_count >= self.window_cutoff {
            return Err(Unhealthy::Lopsided);
        }
        Ok(())
    }
}

/// The generator. Each output replaces the key, so what it holds now doesn't reveal what it gave before.
pub struct Generator {
    key: [u8; 32],
}

impl Generator {
    /// Keyed from every source. `kept` is whatever the disk's seed sector holds: it's only ever mixed in, so a blank or
    /// hostile one can't make the key weaker than the others make it.
    pub fn new(hardware: &[u8], jitter: &[u8], kept: &[u8]) -> Self {
        let mut h = blake3::Hasher::new_derive_key("LanternOS RFC-0041 rng-driver start-up key");
        for source in [hardware, jitter, kept] {
            h.update(&(source.len() as u64).to_le_bytes());
            h.update(source);
        }
        let key = *h.finalize().as_bytes();
        h.zeroize();
        Self { key }
    }

    /// The seed to keep for the next boot. It must be on the disk before the first [`output`](Self::output) leaves.
    pub fn next_seed(&mut self) -> [u8; 32] {
        self.step()
    }

    /// The next output, after mixing in `fresh`.
    pub fn output(&mut self, fresh: &[u8; FRESH_BYTES]) -> [u8; OUTPUT_BYTES] {
        let mut h = blake3::Hasher::new_keyed(&self.key);
        h.update(fresh);
        self.key = *h.finalize().as_bytes();
        h.zeroize();
        let mut block = self.step();
        let mut out = [0u8; OUTPUT_BYTES];
        out.copy_from_slice(&block[..OUTPUT_BYTES]);
        block.zeroize();
        out
    }

    /// One ChaCha20 block under the key: its first half becomes the key, its second is returned.
    fn step(&mut self) -> [u8; 32] {
        let mut block = [0u8; 64];
        // The nonce is constant because no key is used twice.
        ChaCha20::new(&self.key.into(), &[0u8; 12].into()).apply_keystream(&mut block);
        self.key.copy_from_slice(&block[..32]);
        let mut out = [0u8; 32];
        out.copy_from_slice(&block[32..]);
        block.zeroize();
        out
    }
}

impl Drop for Generator {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

/// The next word a register holds that differs from `last`, in at most `tries` reads. The K3's generator repeats a word
/// until it has a new one, so a repeat is a wait, not a sample. `None` if it stays stuck.
pub fn fresh_word(last: &mut Option<u32>, tries: usize, mut read: impl FnMut() -> u32) -> Option<u32> {
    let word = (0..tries).map(|_| read()).find(|&w| Some(w) != *last)?;
    *last = Some(word);
    Some(word)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stand-in for a good source.
    fn noise(seed: u8, len: usize) -> Vec<u8> {
        let mut out = vec![0; len];
        blake3::Hasher::new().update(&[seed]).finalize_xof().fill(&mut out);
        out
    }

    #[test]
    fn a_good_source_passes_for_a_long_time() {
        assert_eq!(Health::hardware().check(&noise(1, 1 << 20)), Ok(()));
        assert_eq!(Health::jitter().check(&noise(2, 1 << 20)), Ok(()));
    }

    #[test]
    fn a_stuck_source_fails_at_the_cutoff_and_not_before() {
        for (new, cutoff) in [(Health::hardware as fn() -> Health, 9), (Health::jitter, 31)] {
            assert_eq!(new().check(&vec![7; cutoff - 1]), Ok(()));
            assert_eq!(new().check(&vec![7; cutoff]), Err(Unhealthy::Repeated));
        }
    }

    #[test]
    fn a_lopsided_source_fails_though_it_never_repeats_for_long() {
        // Every other sample is the same: no run, but half of each window.
        let mut samples = noise(3, START_BYTES);
        samples.iter_mut().step_by(2).for_each(|s| *s = 0);
        assert_eq!(Health::hardware().check(&samples), Err(Unhealthy::Lopsided));
        // Jitter may be that poor, but not three in four.
        assert_eq!(Health::jitter().check(&samples), Ok(()));
        let mut samples = noise(4, JITTER_BYTES);
        samples.iter_mut().enumerate().filter(|(i, _)| i % 4 != 3).for_each(|(_, s)| *s = 0);
        assert_eq!(Health::jitter().check(&samples), Err(Unhealthy::Lopsided));
    }

    #[test]
    fn the_tests_carry_on_across_calls() {
        let mut h = Health::hardware();
        assert_eq!(h.check(&[5; 5]), Ok(()));
        assert_eq!(h.check(&[5; 4]), Err(Unhealthy::Repeated));
    }

    #[test]
    fn each_source_alone_changes_everything() {
        let make = |a: u8, b: u8, c: u8| {
            Generator::new(&noise(a, START_BYTES), &noise(b, JITTER_BYTES), &noise(c, 512)).output(&[0; FRESH_BYTES])
        };
        let base = make(1, 2, 3);
        assert_eq!(base, make(1, 2, 3), "only the sources decide it");
        let others = [make(9, 2, 3), make(1, 9, 3), make(1, 2, 9)];
        assert!(others.iter().all(|o| *o != base));
    }

    #[test]
    fn bytes_cant_move_between_sources() {
        let out = |a: &[u8], b: &[u8]| Generator::new(a, b, &[]).output(&[0; FRESH_BYTES]);
        assert_ne!(out(b"ab", b"c"), out(b"a", b"bc"));
    }

    #[test]
    fn the_kept_seed_isnt_an_output_and_outputs_dont_repeat() {
        let mut g = Generator::new(&[], &[], &[]);
        let seed = g.next_seed();
        let mut seen = std::collections::HashSet::new();
        assert!((0..10_000).all(|_| seen.insert(g.output(&[0; FRESH_BYTES]))), "even with a dead source after start-up");
        assert!(!seen.iter().any(|o| o[..] == seed[..OUTPUT_BYTES]));
    }

    #[test]
    fn fresh_hardware_bytes_change_the_next_output() {
        let make = |fresh: u8| Generator::new(&[], &[], &[]).output(&[fresh; FRESH_BYTES]);
        assert_ne!(make(1), make(2));
    }

    #[test]
    fn a_step_is_rfc_8439s_keystream() {
        // RFC 8439 A.1, test vector 1: a zero key and nonce, block 0.
        let mut g = Generator { key: [0; 32] };
        let out = g.step();
        assert_eq!(g.key[..8], [0x76, 0xb8, 0xe0, 0xad, 0xa0, 0xf1, 0x3d, 0x90]);
        assert_eq!(out[..8], [0xda, 0x41, 0x59, 0x7c, 0x51, 0x57, 0x48, 0x8d]);
    }

    #[test]
    fn a_register_word_counts_only_once_it_changes() {
        let mut words = [4, 4, 4, 9, 9, 1].into_iter();
        let mut last = None;
        let mut next = |last: &mut _| fresh_word(last, 3, || words.next().unwrap());
        assert_eq!(next(&mut last), Some(4));
        assert_eq!(next(&mut last), Some(9));
        assert_eq!(next(&mut last), Some(1));
        assert_eq!(fresh_word(&mut last, 100, || 1), None, "stuck");
    }
}

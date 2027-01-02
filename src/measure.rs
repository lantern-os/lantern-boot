//! [RFC-0041](../../lantern-rfcs/rfcs/0041-root-of-trust-on-the-k3.md) step 5: the list of what booted, in the page
//! `lantern_abi::measure` describes, which this must match.
//!
//! Each stage measures the next, as TCG DICE has it: the EFI loader hashes this image before starting it, since an image
//! can't hash itself once it's running, and this image hashes each program it starts. The summary is a chain over every
//! name and hash in order, so two systems with the same summary started the same things.

pub const PAGE: usize = 4096;
const ENTRIES_AT: usize = 64;
const NAME_LEN: usize = 24;
const ENTRY_LEN: usize = NAME_LEN + 32;
/// Changing this, or what [`Measurements::add`] feeds it, changes every summary.
const CONTEXT: &str = "LanternOS boot measurement v1";
pub const IMAGE: &str = "boot image";

/// A hash as hexadecimal.
pub struct Hex<'a>(pub &'a [u8; 32]);

impl core::fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

pub struct Measurements {
    page: [u8; PAGE],
    count: usize,
    summary: [u8; 32],
}

impl Measurements {
    /// Starts the list, with this image's hash if its loader took one.
    pub fn new(image: Option<[u8; 32]>) -> Self {
        let mut m = Self { page: [0; PAGE], count: 0, summary: [0; 32] };
        m.page[..8].copy_from_slice(b"LMEASUR1");
        if let Some(hash) = image {
            m.add(IMAGE, hash);
        }
        m
    }

    pub fn program(&mut self, name: &str, elf: &[u8]) {
        self.add(name, *blake3::hash(elf).as_bytes());
    }

    fn add(&mut self, name: &str, hash: [u8; 32]) {
        let at = ENTRIES_AT + self.count * ENTRY_LEN;
        assert!(name.len() <= NAME_LEN && at + ENTRY_LEN <= PAGE, "a measurement must fit the page");
        self.page[at..at + name.len()].copy_from_slice(name.as_bytes());
        self.page[at + NAME_LEN..at + ENTRY_LEN].copy_from_slice(&hash);
        self.count += 1;
        let mut h = blake3::Hasher::new_derive_key(CONTEXT);
        h.update(&self.summary);
        // The name with its padding, so its length is fixed.
        h.update(&self.page[at..at + ENTRY_LEN]);
        self.summary = *h.finalize().as_bytes();
        self.page[8..12].copy_from_slice(&(self.count as u32).to_le_bytes());
        self.page[16..48].copy_from_slice(&self.summary);
    }

    pub fn page(&self) -> &[u8; PAGE] {
        &self.page
    }

    pub fn count(&self) -> usize {
        self.count
    }

    pub fn summary(&self) -> &[u8; 32] {
        &self.summary
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_is_what_lantern_abi_reads() {
        // `lantern_abi::measure`'s test reads exactly this, but for the summary.
        let mut m = Measurements::new(Some([0x11; 32]));
        m.add("shell", [0x22; 32]);
        let mut want = [0u8; PAGE];
        want[..8].copy_from_slice(b"LMEASUR1");
        want[8] = 2;
        want[16..48].copy_from_slice(m.summary());
        want[64..74].copy_from_slice(b"boot image");
        want[88..120].fill(0x11);
        want[120..125].copy_from_slice(b"shell");
        want[144..176].fill(0x22);
        assert!(m.page() == &want);
    }

    #[test]
    fn the_summary_depends_on_every_name_hash_and_their_order() {
        let of = |list: &[(&str, u8)]| {
            let mut m = Measurements::new(None);
            list.iter().for_each(|&(n, h)| m.add(n, [h; 32]));
            *m.summary()
        };
        let base = of(&[("a", 1), ("b", 2)]);
        for other in [&[("b", 2), ("a", 1)][..], &[("a", 1), ("b", 3)], &[("a", 1), ("c", 2)], &[("a", 1)], &[("a", 1), ("b", 2), ("b", 2)]] {
            assert_ne!(of(other), base);
        }
        assert_ne!(Measurements::new(None).summary(), Measurements::new(Some([0; 32])).summary());
    }

    #[test]
    fn a_program_is_hashed_with_blake3() {
        let mut m = Measurements::new(None);
        m.program("empty", b"");
        // BLAKE3's published hash of no bytes.
        assert_eq!(m.page()[88..92], [0xaf, 0x13, 0x49, 0xb9]);
    }
}

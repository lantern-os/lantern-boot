//! The machine seed ([RFC-0041](../../lantern-rfcs/rfcs/0041-root-of-trust-on-the-k3.md) step 3): what its sector on the
//! disk looks like, and how each of the system's keys comes from it. No syscalls, so it can be tested on a host;
//! `src/main.rs` is the program around it.
//!
//! The seed is 256 random bits, made once, on the machine's first start. It isn't protected from whoever holds the disk.
//! Nobody else has it, which is what the constants it replaces couldn't say.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use lantern_abi::block::SECTOR;
use lantern_crypto::hash::{self, MacKey, HASH_LEN};

pub const SEED_LEN: usize = 32;
const MAGIC: &[u8; 8] = b"LMSEED01";
const SEED_AT: usize = 8;
const CHECK_AT: usize = SEED_AT + SEED_LEN;
const END: usize = CHECK_AT + HASH_LEN;

/// What a key is for. Each purpose gets a key that says nothing about the others or the seed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Purpose {
    AppSigning,
    Store,
    Wallet,
    Archive,
}

impl Purpose {
    /// Changing one of these loses everything its key sealed.
    const fn name(self) -> &'static [u8] {
        match self {
            Purpose::AppSigning => b"LanternOS machine key v1: app signing",
            Purpose::Store => b"LanternOS machine key v1: store sealing",
            Purpose::Wallet => b"LanternOS machine key v1: wallet root sealing",
            Purpose::Archive => b"LanternOS machine key v1: audit archive sealing",
        }
    }
}

pub struct MachineSeed(MacKey);

impl MachineSeed {
    pub fn from_random_bytes(bytes: [u8; SEED_LEN]) -> Self {
        Self(MacKey::from_random_bytes(bytes))
    }

    /// The key for `purpose`: BLAKE3, keyed by the seed, of its name.
    pub fn key(&self, purpose: Purpose) -> [u8; HASH_LEN] {
        *self.0.compute(purpose.name()).as_bytes()
    }
}

/// What the seed's sector holds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sector {
    Kept([u8; SEED_LEN]),
    /// All zeros, as `lantern-mkdisk` leaves it: a first start.
    Empty,
    /// Anything else. It's never used, and never overwritten: it may be a seed that data still depends on.
    Unknown,
}

pub fn read_sector(sector: &[u8; SECTOR]) -> Sector {
    if sector.iter().all(|&b| b == 0) {
        return Sector::Empty;
    }
    let rest_is_blank = sector[END..].iter().all(|&b| b == 0);
    if &sector[..SEED_AT] != MAGIC || sector[CHECK_AT..END] != *hash::hash(&sector[..CHECK_AT]).as_bytes() || !rest_is_blank {
        return Sector::Unknown;
    }
    let mut seed = [0u8; SEED_LEN];
    seed.copy_from_slice(&sector[SEED_AT..CHECK_AT]);
    Sector::Kept(seed)
}

pub fn write_sector(seed: &[u8; SEED_LEN], sector: &mut [u8; SECTOR]) {
    sector.fill(0);
    sector[..SEED_AT].copy_from_slice(MAGIC);
    sector[SEED_AT..CHECK_AT].copy_from_slice(seed);
    let check = hash::hash(&sector[..CHECK_AT]);
    sector[CHECK_AT..END].copy_from_slice(check.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    const PURPOSES: [Purpose; 4] = [Purpose::AppSigning, Purpose::Store, Purpose::Wallet, Purpose::Archive];

    #[test]
    fn a_seed_reads_back_and_a_blank_sector_is_a_first_start() {
        let mut sector = [0xffu8; SECTOR];
        write_sector(&[7; SEED_LEN], &mut sector);
        assert_eq!(read_sector(&sector), Sector::Kept([7; SEED_LEN]));
        assert_eq!(read_sector(&[0; SECTOR]), Sector::Empty);
    }

    #[test]
    fn any_changed_byte_makes_it_unknown_never_empty_or_another_seed() {
        let mut good = [0u8; SECTOR];
        write_sector(&[7; SEED_LEN], &mut good);
        for at in 0..SECTOR {
            let mut bad = good;
            bad[at] ^= 1;
            assert_eq!(read_sector(&bad), Sector::Unknown, "byte {at}");
        }
    }

    #[test]
    fn each_purpose_and_each_machine_has_its_own_key() {
        let keys: Vec<_> = [1u8, 2]
            .iter()
            .flat_map(|&s| PURPOSES.map(|p| MachineSeed::from_random_bytes([s; SEED_LEN]).key(p)))
            .collect();
        for (i, a) in keys.iter().enumerate() {
            assert!(keys[i + 1..].iter().all(|b| a != b));
            assert!(*a != [1; 32] && *a != [2; 32], "a key is never the seed");
        }
    }

    #[test]
    fn the_keys_stay_what_they_are() {
        // What's on people's disks depends on these. A failure here means their data would be lost.
        let keys = PURPOSES.map(|p| MachineSeed::from_random_bytes([7; SEED_LEN]).key(p));
        let first: Vec<_> = keys.iter().map(|k| u32::from_be_bytes(k[..4].try_into().unwrap())).collect();
        assert_eq!(first, PINNED);
    }

    const PINNED: [u32; 4] = [9343693, 3588875909, 2804252223, 359664179];
}

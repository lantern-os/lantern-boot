//! The program both drivers are: start-up, then two clients, the wallet and the keystore, served 24 bytes
//! a call (`lantern_abi::net::random`). The shell may ask how it is, and gets no random bytes.
//!
//! It serves nothing until each source has passed its health tests and the seed on the disk has been replaced. If a test
//! fails then, or later, it tells the shell, and refuses every request from then on.

use lantern_abi::block::{BlockError, Client, SECTOR};
use lantern_abi::frame::{status, Channel};
use lantern_abi::net::{random_badge, reply_random, reply_random_state, RandomState};
use lantern_abi::sys;
use lantern_rng::{Generator, Health, FRESH_BYTES, JITTER_BYTES, OUTPUT_BYTES, START_BYTES};
use zeroize::Zeroize;

// Granted by the loader (`src/system/loader.rs`), to both drivers.
const ENDPOINT: usize = 1;
const FAILURE: usize = 6;
const VOLUME: usize = 7;

const JITTER_VADDR: usize = 0x9700_0000;
const VOLUME_VADDR: usize = 0x9700_1000;

/// What the shell is told when the driver gives up: a driver's own steps are below 32.
const FAILED_HARDWARE: usize = 32;
const FAILED_HARDWARE_HEALTH: usize = 33;
const FAILED_JITTER_HEALTH: usize = 34;
const FAILED_KEPT_SEED: usize = 35;

/// Hardware that fills a buffer with random bytes, or `None` once it stops giving any.
pub trait Source {
    fn fill(&mut self, out: &mut [u8]) -> Option<()>;
}

pub fn run(source: Result<impl Source, usize>) -> ! {
    lantern_abi::rt::report_panics_via(FAILURE);
    let mut source = source.unwrap_or_else(|step| fail(step));
    let mut health = Health::hardware();
    let (mut generator, kept) = start(&mut source, &mut health).unwrap_or_else(|step| fail(step));
    let mut outputs = 0;
    loop {
        let Ok(received) = sys::recv(ENDPOINT) else { continue };
        match received.badge {
            random_badge::WALLET | random_badge::KEYSTORE => {}
            random_badge::READER => {
                let _ = reply_random_state(RandomState::Serving { kept, outputs });
                continue;
            }
            _ => {
                let _ = sys::reply_with_label(status::ACCESS as u32, [0, 0, 0]);
                continue;
            }
        }
        match next(&mut source, &mut health, &mut generator) {
            Ok(mut bytes) => {
                let _ = reply_random(Some(bytes));
                outputs += 1;
                bytes.zeroize();
            }
            Err(step) => {
                let _ = reply_random(None);
                drop(generator);
                fail(step)
            }
        }
    }
}

/// Tests the sources, keys the generator from them, and replaces the kept seed, if the disk has a place for one.
fn start(source: &mut impl Source, health: &mut Health) -> Result<(Generator, bool), usize> {
    let mut hardware = [0u8; START_BYTES];
    source.fill(&mut hardware).ok_or(FAILED_HARDWARE)?;
    health.check(&hardware).map_err(|_| FAILED_HARDWARE_HEALTH)?;
    // SAFETY: the loader mapped boot's page of samples read/write at JITTER_VADDR, for this program alone.
    let jitter = unsafe { &mut *(JITTER_VADDR as *mut [u8; JITTER_BYTES]) };
    Health::jitter().check(jitter).map_err(|_| FAILED_JITTER_HEALTH)?;
    // SAFETY: the loader mapped the channel shared with the volume read/write at VOLUME_VADDR.
    let mut volume = Client { channel: unsafe { Channel::new(VOLUME, VOLUME_VADDR as *mut u8) } };
    let mut sector = [0u8; SECTOR];
    let kept = match volume.read(0, &mut sector) {
        Ok(()) => true,
        // A disk made before RFC-0041 has no partition for a seed: the other two sources are the key.
        Err(BlockError::Status(status::ACCESS)) => false,
        Err(_) => return Err(FAILED_KEPT_SEED),
    };
    let mut generator = Generator::new(&hardware, jitter, &sector);
    hardware.zeroize();
    jitter.zeroize();
    sector.zeroize();
    if kept {
        // Before anything is served, so no boot can start from a seed that an earlier one used.
        sector[..32].copy_from_slice(&generator.next_seed());
        volume.write(0, &sector).map_err(|_| FAILED_KEPT_SEED)?;
        sector.zeroize();
    }
    Ok((generator, kept))
}

fn next(source: &mut impl Source, health: &mut Health, generator: &mut Generator) -> Result<[u8; OUTPUT_BYTES], usize> {
    let mut fresh = [0u8; FRESH_BYTES];
    source.fill(&mut fresh).ok_or(FAILED_HARDWARE)?;
    health.check(&fresh).map_err(|_| FAILED_HARDWARE_HEALTH)?;
    let out = generator.output(&fresh);
    fresh.zeroize();
    Ok(out)
}

/// Refuses every request, for good, and tells the shell why if it asks.
pub fn refuse(why: RandomState) -> ! {
    loop {
        let Ok(received) = sys::recv(ENDPOINT) else { continue };
        let _ = if received.badge == random_badge::READER { reply_random_state(why) } else { reply_random(None) };
    }
}

/// Reports the step that failed, then refuses every request: the wallet then has no randomness, and makes no root.
fn fail(step: usize) -> ! {
    let _ = sys::signal_with(FAILURE, step, 0);
    refuse(RandomState::Failed(step))
}

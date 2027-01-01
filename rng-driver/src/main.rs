//! `lantern-rng-driver` — [RFC-0035](../../lantern-rfcs/rfcs/0035-pairwise-network-identities.md)'s source of randomness: a
//! virtio-rng device (QEMU's `-device virtio-rng-device`), behind the generator that
//! [RFC-0041](../../lantern-rfcs/rfcs/0041-root-of-trust-on-the-k3.md) step 2 puts in front of every hardware source
//! (`src/lib.rs`, `src/service.rs`). `src/k3.rs` is the same program for the SpacemiT K3.
//!
//! It holds the device's register page, its `IrqHandler`, a DMA `Untyped` for one page (its queue and buffer), its own
//! VSpace, boot's page of timing samples, and the volume's capability for the kept seed's partition. It is trusted with
//! memory, as every DMA driver is without an IOMMU over its device.

#![no_std]
#![no_main]
#![forbid(unsafe_op_in_unsafe_fn)]

mod service;

use lantern_abi::sys::{self, frame, irq, retype};
use lantern_abi::wire::MapPerms;
use lantern_virtio::{Queue, Regs, DESC_WRITE};

// Granted by the loader (`src/system/loader.rs`), with `service`'s.
const IRQ: usize = 2;
const NOTIFY: usize = 3;
const DMA_MEMORY: usize = 4;
const SELF_VSPACE: usize = 5;
// Its own.
const PAGE: usize = 10;

const REGS: Regs = Regs(0x9500_0000);
const PAGE_VADDR: usize = 0x9600_0000;
/// Where the device writes, after the queue, and the most it's asked for at once.
const BUFFER: usize = 1024;
const BUFFER_LEN: usize = 1024;
const DEVICE_ID_RNG: u32 = 4;

/// An `arg0` flag: the machine has no such device.
const ABSENT: usize = 1;

lantern_abi::entry!(run);

fn run(arg0: usize) -> ! {
    // No device: the loader found none, so there's nothing to report, only every request to refuse.
    if arg0 & ABSENT != 0 {
        service::refuse(lantern_abi::net::RandomState::Absent);
    }
    service::run(Virtio::start())
}

struct Virtio(Queue);

impl Virtio {
    fn start() -> Result<Self, usize> {
        lantern_virtio::begin(REGS, DEVICE_ID_RNG, 0)?;
        let rw = MapPerms::READ.union(MapPerms::WRITE).union(MapPerms::USER);
        retype::frame_small(DMA_MEMORY, PAGE).map_err(|_| 2usize)?;
        frame::map(PAGE, SELF_VSPACE, PAGE_VADDR, rw).map_err(|_| 3usize)?;
        let paddr = frame::address(PAGE).map_err(|_| 4usize)? as u64;
        let queue = Queue::new(REGS, 0, PAGE_VADDR, paddr)?;
        lantern_virtio::finish(REGS);
        irq::set_notification(IRQ, NOTIFY).map_err(|_| 8usize)?;
        Ok(Self(queue))
    }
}

impl service::Source for Virtio {
    /// Asks the device again until it has given that many. `None` if it stops answering.
    fn fill(&mut self, out: &mut [u8]) -> Option<()> {
        let queue = &mut self.0;
        let mut have = 0;
        while have < out.len() {
            let want = (out.len() - have).min(BUFFER_LEN);
            queue.descriptor(0, queue.paddr(BUFFER), want as u32, DESC_WRITE, 0);
            queue.offer(REGS, 0);
            let got = loop {
                if let Some((_, len)) = queue.take_used() {
                    break len as usize;
                }
                sys::wait(NOTIFY).ok()?;
                REGS.ack();
                let _ = irq::ack(IRQ);
            };
            let got = got.min(want);
            // SAFETY: the buffer is inside the DMA page mapped at PAGE_VADDR, which the device has finished writing.
            let written = unsafe { core::slice::from_raw_parts_mut((PAGE_VADDR + BUFFER) as *mut u8, got) };
            out[have..have + got].copy_from_slice(written);
            written.fill(0);
            have += got;
        }
        Some(())
    }
}

//! [RFC-0039](../../lantern-rfcs/rfcs/0039-bring-up-on-the-k3-pico-itx.md) §4: a DesignWare PCIe root complex with
//! SpacemiT's glue, the K3's (`spacemit,k1-pcie`), as its firmware leaves it.
//!
//! Boot doesn't bring a link up: the firmware has trained it, with the clocks, resets and PHYs on, and a host whose link
//! is down has no disk. Boot uses a link that is up, through the controller's outbound address-translation unit (iATU).
//! The unit is the "unrolled" kind: region `r`'s registers are at `atu + r × 0x200`. As U-Boot does, region 0 carries
//! memory requests and region 1 configuration requests.
//!
//! Every function takes register blocks' addresses, so host tests run them against memory.

/// The glue's link status, in its `link` block: the physical layer's and the data-link layer's link-up bits.
const LINK_STATUS: usize = 0x4;
const SMLH_LINK_UP: u32 = 1 << 1;
const RDLH_LINK_UP: u32 = 1 << 12;

/// An outbound region's registers, from its base.
const CTRL1: usize = 0x00;
const CTRL2: usize = 0x04;
const LOWER_BASE: usize = 0x08;
const UPPER_BASE: usize = 0x0c;
const LIMIT: usize = 0x10;
const LOWER_TARGET: usize = 0x14;
const UPPER_TARGET: usize = 0x18;
const REGION_STRIDE: usize = 0x200;
const REGION_ENABLE: u32 = 1 << 31;

/// `CTRL1`'s request types.
pub const TYPE_MEM: u32 = 0;
/// A type 0 configuration request: to the bus right below the root port.
pub const TYPE_CFG0: u32 = 4;

/// The region for the device's registers, and the one for configuration requests.
pub const REGION_MEM: usize = 0;
pub const REGION_CFG: usize = 1;

/// How many times [`outbound`] reads a region's enable back before giving up. The unit confirms within a few reads.
const ENABLE_LOOKS: usize = 10_000;

/// The root port's own configuration registers, in `dbi`.
const COMMAND: usize = 0x04;
const COMMAND_MEMORY: u32 = 1 << 1;
const COMMAND_BUS_MASTER: u32 = 1 << 2;
const BUS_NUMBERS: usize = 0x18;
const MEMORY_WINDOW: usize = 0x20;

/// A configuration-request address: `bus`, device 0, `function`, register 0. A link has one device, device 0.
pub fn cfg_target(bus: u32, function: u32) -> u64 {
    ((bus & 0xff) << 24 | (function & 7) << 16) as u64
}

fn read(address: usize) -> u32 {
    // SAFETY: each caller's contract makes `address` one of a register block's 32-bit registers.
    unsafe { core::ptr::read_volatile(address as *const u32) }
}

fn write(address: usize, value: u32) {
    // SAFETY: as `read`.
    unsafe { core::ptr::write_volatile(address as *mut u32, value) }
}

/// Whether the link is up: both the physical and data-link layers.
///
/// # Safety
/// `link` must be the glue's `link` register block, or memory standing in for it.
pub unsafe fn link_up(link: usize) -> bool {
    let status = read(link + LINK_STATUS);
    status & SMLH_LINK_UP != 0 && status & RDLH_LINK_UP != 0
}

/// Points outbound region `region` at bus address `target`: `size` bytes at CPU address `cpu` become requests of type
/// `kind`. `false`, and the region untouched, if the range is empty or crosses a 4 GiB boundary (its limit register
/// holds only the low 32 bits); `false` too if the unit doesn't confirm the region is enabled.
///
/// # Safety
/// `atu` must be the controller's iATU register block, or memory standing in for it, with room for `region`.
pub unsafe fn outbound(atu: usize, region: usize, kind: u32, cpu: u64, target: u64, size: u64) -> bool {
    let Some(last) = size.checked_sub(1).and_then(|s| cpu.checked_add(s)) else { return false };
    if cpu >> 32 != last >> 32 {
        return false;
    }
    let r = atu + region * REGION_STRIDE;
    write(r + LOWER_BASE, cpu as u32);
    write(r + UPPER_BASE, (cpu >> 32) as u32);
    write(r + LIMIT, last as u32);
    write(r + LOWER_TARGET, target as u32);
    write(r + UPPER_TARGET, (target >> 32) as u32);
    write(r + CTRL1, kind);
    write(r + CTRL2, REGION_ENABLE);
    (0..ENABLE_LOOKS).any(|_| read(r + CTRL2) & REGION_ENABLE != 0)
}

/// Sets the root port up for one device below it: primary bus `bus`, secondary and subordinate `bus + 1`, and memory
/// decoding and bus mastering on, so the device's DMA reaches memory. The secondary latency timer is kept, and the
/// status register is written with zeros, which clears nothing.
///
/// # Safety
/// `dbi` must be the root port's own register block, or memory standing in for it.
pub unsafe fn root_port(dbi: usize, bus: u32) {
    let below = (bus + 1) & 0xff;
    let numbers = read(dbi + BUS_NUMBERS);
    write(dbi + BUS_NUMBERS, numbers & 0xff00_0000 | below << 16 | below << 8 | bus & 0xff);
    let command = read(dbi + COMMAND) & 0xffff;
    write(dbi + COMMAND, command | COMMAND_MEMORY | COMMAND_BUS_MASTER);
}

/// Opens the root port's memory window over bus addresses `[base, base + size)`, in its 1 MiB granules, so it forwards
/// requests to a device's registers there. `false`, and the window untouched, if the range isn't below 4 GiB, the most a
/// bridge's (non-prefetchable) memory window reaches.
///
/// # Safety
/// As [`root_port`].
pub unsafe fn memory_window(dbi: usize, base: u64, size: u64) -> bool {
    let Some(last) = size.checked_sub(1).and_then(|s| base.checked_add(s)) else { return false };
    if last >> 32 != 0 {
        return false;
    }
    let granule = |address: u64| (address >> 16) as u32 & 0xfff0;
    write(dbi + MEMORY_WINDOW, granule(last) << 16 | granule(base));
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Memory standing in for a register block, as 32-bit words.
    fn block(words: usize) -> Vec<u32> {
        vec![0; words]
    }

    fn at(b: &mut [u32]) -> usize {
        b.as_mut_ptr() as usize
    }

    #[test]
    fn a_link_is_up_only_with_both_layers_up() {
        let mut link = block(2);
        for (status, up) in [(0, false), (SMLH_LINK_UP, false), (RDLH_LINK_UP, false), (SMLH_LINK_UP | RDLH_LINK_UP, true)] {
            link[1] = status | 0x0fc0;
            // SAFETY: memory standing in for the block.
            assert_eq!(unsafe { link_up(at(&mut link)) }, up, "{status:#x}");
        }
    }

    #[test]
    fn a_region_is_programmed_as_u_boot_programs_it() {
        let mut atu = block(2 * REGION_STRIDE / 4);
        let (base, region) = (at(&mut atu), REGION_CFG * REGION_STRIDE / 4);
        // The K3's configuration window, at bus 1, function 2.
        // SAFETY: memory standing in for the block, with room for region 1.
        assert!(unsafe { outbound(base, REGION_CFG, TYPE_CFG0, 0x11_0000_0000, cfg_target(1, 2), 0x1000) });
        assert_eq!(&atu[region..region + 7], &[TYPE_CFG0, REGION_ENABLE, 0, 0x11, 0xfff, 0x0102_0000, 0]);
        assert!(atu[..REGION_STRIDE / 4].iter().all(|&w| w == 0), "region 0 is left alone");
    }

    #[test]
    fn a_region_that_crosses_4_gib_or_is_empty_is_refused() {
        let mut atu = block(REGION_STRIDE / 4);
        let base = at(&mut atu);
        // SAFETY: memory standing in for the block.
        unsafe {
            assert!(!outbound(base, REGION_MEM, TYPE_MEM, 0x18_0000_0000, 0x18_0000_0000, 0x1_0000_0000 + 0x1000));
            assert!(!outbound(base, REGION_MEM, TYPE_MEM, 0x1_0000_0000, 0, 0));
            assert!(!outbound(base, REGION_MEM, TYPE_MEM, u64::MAX - 0xfff, 0, 0x2000));
            assert!(!outbound(base, REGION_MEM, TYPE_MEM, 0xffff_f000, 0, 0x2000));
        }
        assert!(atu.iter().all(|&w| w == 0), "a refused region is untouched");
        // A whole 4 GiB half fits.
        // SAFETY: as above.
        assert!(unsafe { outbound(base, REGION_MEM, TYPE_MEM, 0x18_0000_0000, 0x18_0000_0000, 0x1_0000_0000) });
        assert_eq!(atu[LIMIT / 4], 0xffff_ffff);
    }

    #[test]
    fn the_root_port_gets_one_bus_below_it_and_forwards_dma() {
        let mut dbi = block(MEMORY_WINDOW / 4 + 1);
        dbi[COMMAND / 4] = 0x0010_0000 | 1; // a capability-list status bit, and I/O decoding on
        dbi[BUS_NUMBERS / 4] = 0x4000_0000; // a latency timer, and no buses
        // SAFETY: memory standing in for the block.
        unsafe { root_port(at(&mut dbi), 0) };
        assert_eq!(dbi[BUS_NUMBERS / 4], 0x4001_0100);
        assert_eq!(dbi[COMMAND / 4], 1 | COMMAND_MEMORY | COMMAND_BUS_MASTER, "status is written with zeros");
    }

    #[test]
    fn the_memory_window_covers_the_registers_in_1_mib_granules() {
        let mut dbi = block(MEMORY_WINDOW / 4 + 1);
        let base = at(&mut dbi);
        // SAFETY: memory standing in for the block.
        unsafe {
            // A 16 KiB BAR at the K3's 32-bit window's start: the window's 1 MiB granule.
            assert!(memory_window(base, 0x11_0000, 0x4000));
            assert_eq!(dbi[MEMORY_WINDOW / 4], 0x0010_0010);
            // Across a granule boundary: two granules.
            assert!(memory_window(base, 0x1ff000, 0x2000));
            assert_eq!(dbi[MEMORY_WINDOW / 4], 0x0020_0010);
            assert!(!memory_window(base, 0xffff_f000, 0x2000));
            assert!(!memory_window(base, 0x1000, 0));
        }
        assert_eq!(dbi[MEMORY_WINDOW / 4], 0x0020_0010, "a refused window is untouched");
    }
}

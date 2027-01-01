//! [RFC-0040](../../lantern-rfcs/rfcs/0040-iommu-confined-drivers.md): the machine's RISC-V IOMMU (specification 1.0),
//! programmed once by boot, so each driver's device reaches that driver's own DMA memory and nothing else.
//!
//! - **The tables:** [`Tables::build`] writes a three-level device directory with a valid context for each given device
//!   only, each pointing at a first-stage Sv39 table with one 2 MiB leaf that maps the window to itself. It's a pure
//!   function over memory, so host tests walk what it writes.
//! - **The registers:** [`enable`] points the IOMMU at them, and on the K3 clears the bits that bypass it. A K3 port's bit
//!   must be clear before the port is brought up: once a port's link is up in bypass, clearing the bit breaks its DMA
//!   instead of confining it (seen on the board). The firmware's boot script clears it for the disk's port; boot can only
//!   check, and refuses the machine if it wasn't ([`IommuError::Bypassed`]).
//!
//! Nothing changes the tables or the registers after that, and no program is given a capability to either.

// Host tests run the tables' half only.
#![cfg_attr(not(target_arch = "riscv64"), allow(dead_code))]

/// A window's size and alignment: a driver's DMA `Untyped`, one Sv39 level-1 leaf.
pub const WINDOW: u64 = 2 << 20;
/// The most devices confined.
pub const MAX_WINDOWS: usize = 2;
const PAGE: usize = 4096;
/// The directory's root; then, for each device at worst, two more directory pages and two page-table pages.
const TABLE_PAGES: usize = 1 + 4 * MAX_WINDOWS;

/// `device_id` may reach `[base, base + WINDOW)`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Window {
    pub device_id: u32,
    pub base: u64,
}

/// Why the IOMMU can't be used. Boot refuses the machine (RFC-0040).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IommuError {
    /// Not specification 1.x, no Sv39, or it can't address the tables or a window.
    Unsupported,
    /// A window that isn't 2 MiB-aligned below 256 GiB, a device ID over 24 bits, one given twice, or too many.
    BadWindow,
    /// It wouldn't take a setting, or didn't answer in time: which step.
    Stuck(&'static str),
    /// A port whose device gets a window was brought up bypassing the IOMMU, so its DMA can't be put through it any more.
    Bypassed,
}

/// The K3's register whose bits send PCIe ports around the IOMMU: every such bit, which [`enable`] clears, and those of the
/// ports whose devices get windows, which must be clear already.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Bypass {
    pub register: usize,
    pub bits: u32,
    pub windows: u32,
}

impl Bypass {
    /// `iommu`'s bypass register, if it has one, for devices `ids` that get windows.
    pub fn of(iommu: &crate::platform::Iommu, ids: impl IntoIterator<Item = u32>) -> Option<Self> {
        let (register, bits) = iommu.bypass?;
        let windows = ids.into_iter().filter_map(|id| iommu.bypass_bit(id)).fold(0, |a, b| a | b);
        Some(Self { register: register as usize, bits, windows })
    }
}

#[repr(C, align(4096))]
#[derive(Clone, Copy)]
struct Page([u64; PAGE / 8]);

/// Everything the IOMMU reads or writes in memory: the tables, its command queue and its fault queue.
#[repr(C, align(4096))]
pub struct Tables {
    pages: [Page; TABLE_PAGES],
    commands: Page,
    faults: Page,
}

/// A valid directory entry, device context or PTE.
const VALID: u64 = 1;
/// A leaf PTE: valid, readable, writable, user (an IOMMU treats a request without a process as a user's), accessed and
/// dirty (the K3's IOMMU doesn't set those itself). Not executable.
const LEAF: u64 = VALID | 1 << 1 | 1 << 2 | 1 << 4 | 1 << 6 | 1 << 7;
/// `iosatp`'s mode for Sv39.
const IOSATP_SV39: u64 = 8 << 60;
const PPN_SHIFT: u32 = 10;

fn ppn_field(address: u64) -> u64 {
    (address >> 12) << PPN_SHIFT
}

/// A device ID's directory indices, root first, and its context's first word in the last page. Contexts are 64 bytes when
/// the IOMMU supports MSI translation (`extended`), otherwise 32.
fn directory_indices(device_id: u32, extended: bool) -> (usize, usize, usize) {
    let id = device_id as usize;
    if extended {
        (id >> 15 & 0x1ff, id >> 6 & 0x1ff, (id & 0x3f) * 8)
    } else {
        (id >> 16 & 0xff, id >> 7 & 0x1ff, (id & 0x7f) * 4)
    }
}

impl Tables {
    pub const fn new() -> Self {
        Self { pages: [Page([0; PAGE / 8]); TABLE_PAGES], commands: Page([0; PAGE / 8]), faults: Page([0; PAGE / 8]) }
    }

    /// The two parts of this structure, at `at`, as `(address, size)`: what the IOMMU only reads, and what it writes.
    #[allow(dead_code)] // only images that fence devices ask
    pub const fn parts(at: u64) -> [(u64, u64); 2] {
        let read = core::mem::offset_of!(Self, faults) as u64;
        [(at, read), (at + read, core::mem::size_of::<Self>() as u64 - read)]
    }

    /// Writes the tables for `windows`, for an IOMMU that will find this structure at physical address `at`. Every device
    /// not in `windows` has no valid context.
    pub fn build(&mut self, at: u64, windows: &[Window], extended: bool) -> Result<(), IommuError> {
        *self = Self::new();
        if windows.len() > MAX_WINDOWS {
            return Err(IommuError::BadWindow);
        }
        let mut used = 1;
        for (n, w) in windows.iter().enumerate() {
            let end = w.base.checked_add(WINDOW).ok_or(IommuError::BadWindow)?;
            if w.base % WINDOW != 0 || end > 1 << 38 || w.device_id >> 24 != 0 {
                return Err(IommuError::BadWindow);
            }
            let (root, middle, context) = directory_indices(w.device_id, extended);
            let middle_page = self.child(at, 0, root, &mut used);
            let last_page = self.child(at, middle_page, middle, &mut used);
            if self.pages[last_page].0[context] & VALID != 0 {
                return Err(IommuError::BadWindow);
            }
            let top = used;
            used += 1;
            let leaves = self.child(at, top, (w.base >> 30) as usize, &mut used);
            self.pages[leaves].0[(w.base >> 21 & 0x1ff) as usize] = ppn_field(w.base) | LEAF;
            // The context: translation control (valid, and nothing else: no ATS, no page requests, no processes), no second
            // stage, its own address-space ID, and the first-stage table. MSI translation, if there is any, stays off.
            let context = &mut self.pages[last_page].0[context..context + 4];
            context[1] = 0;
            context[2] = (n as u64 + 1) << 12;
            context[3] = IOSATP_SV39 | (at + (top * PAGE) as u64) >> 12;
            context[0] = VALID;
        }
        Ok(())
    }

    /// The page entry `index` of page `parent` points at, taking a fresh one if there's none.
    fn child(&mut self, at: u64, parent: usize, index: usize, used: &mut usize) -> usize {
        let entry = self.pages[parent].0[index];
        if entry & VALID != 0 {
            return (((entry >> PPN_SHIFT) << 12) - at) as usize / PAGE;
        }
        let page = *used;
        *used += 1;
        self.pages[parent].0[index] = ppn_field(at + (page * PAGE) as u64) | VALID;
        page
    }
}

const CAPABILITIES: usize = 0x00;
const FCTL: usize = 0x08;
const DDTP: usize = 0x10;
const CQB: usize = 0x18;
const CQH: usize = 0x20;
const CQT: usize = 0x24;
const FQB: usize = 0x28;
const FQH: usize = 0x30;
const FQT: usize = 0x34;
const CQCSR: usize = 0x48;
const FQCSR: usize = 0x4c;

const CAP_SV39: u64 = 1 << 9;
const CAP_MSI_FLAT: u64 = 1 << 22;
/// Big-endian tables, and 32-bit guest addresses.
const FCTL_BE: u32 = 1;
const FCTL_GXL: u32 = 1 << 2;
const DDTP_BUSY: u64 = 1 << 4;
const DDTP_MODE: u64 = 0xf;
const DDTP_3LVL: u64 = 4;
const QUEUE_ENABLE: u32 = 1;
const QUEUE_ERRORS: u32 = 7 << 8;
const QUEUE_ON: u32 = 1 << 16;
const QUEUE_BUSY: u32 = 1 << 17;
/// Queue sizes, as log2(entries) - 1: a page of 16-byte commands, and of 32-byte fault records.
const COMMANDS_SIZE: u64 = 7;
const FAULTS_SIZE: u64 = 6;
const FAULTS: u32 = 128;
/// Forget every cached context; forget every first-stage translation; then finish everything before (reads and writes).
const COMMANDS: [u64; 3] = [3, 1, 2 | 1 << 12 | 1 << 13];

/// How many times to look at a register before giving up. Each step takes the hardware a few microseconds.
const LOOKS: usize = 1_000_000;

/// What was written before, to memory or a register, is seen by a device before anything written after.
fn barrier() {
    #[cfg(target_arch = "riscv64")]
    // SAFETY: a fence: it only orders memory and device accesses.
    unsafe {
        core::arch::asm!("fence iorw, iorw", options(nostack))
    };
}

struct Registers(usize);

impl Registers {
    fn read32(&self, offset: usize) -> u32 {
        // SAFETY: `enable`'s and `first_fault`'s contracts: `self.0` is the IOMMU's register page.
        unsafe { core::ptr::read_volatile((self.0 + offset) as *const u32) }
    }
    fn write32(&self, offset: usize, value: u32) {
        // SAFETY: as `read32`.
        unsafe { core::ptr::write_volatile((self.0 + offset) as *mut u32, value) }
    }
    fn read64(&self, offset: usize) -> u64 {
        // SAFETY: as `read32`.
        unsafe { core::ptr::read_volatile((self.0 + offset) as *const u64) }
    }
    fn write64(&self, offset: usize, value: u64) {
        // SAFETY: as `read32`.
        unsafe { core::ptr::write_volatile((self.0 + offset) as *mut u64, value) }
    }

    fn set_directory(&self, value: u64, step: &'static str) -> Result<(), IommuError> {
        self.write64(DDTP, value);
        wait(step, || self.read64(DDTP) & DDTP_BUSY == 0)?;
        // A mode it doesn't have isn't taken.
        (self.read64(DDTP) & DDTP_MODE == value & DDTP_MODE).then_some(()).ok_or(IommuError::Stuck(step))
    }

    fn set_queue(&self, csr: usize, enabled: bool, step: &'static str) -> Result<(), IommuError> {
        self.write32(csr, if enabled { QUEUE_ENABLE } else { 0 });
        wait(step, || {
            let now = self.read32(csr);
            now & QUEUE_BUSY == 0 && (now & QUEUE_ON != 0) == enabled
        })
    }
}

fn wait(step: &'static str, mut done: impl FnMut() -> bool) -> Result<(), IommuError> {
    (0..LOOKS).any(|_| done()).then_some(()).ok_or(IommuError::Stuck(step))
}

/// Builds `tables` for `windows` and turns the IOMMU at `registers` on with them. `bypass`'s bits, which send devices around
/// the IOMMU, are cleared last; first, those of the windows' ports must be clear already, or nothing is changed. `flush(address, length)` makes what the CPU wrote to memory
/// visible to a device that doesn't snoop its caches. On an error the machine mustn't be used: what devices can reach
/// isn't known.
///
/// # Safety
/// `registers` must be a RISC-V IOMMU's register page, and `bypass`'s register a 32-bit one, both reachable at those
/// addresses.
/// `tables` must be at its physical address, and nothing may write to it, or to either register block, ever again. No
/// device may be mastering the bus through this IOMMU.
pub unsafe fn enable(
    registers: usize,
    tables: &'static mut Tables,
    windows: &[Window],
    bypass: Option<Bypass>,
    flush: impl Fn(usize, usize),
) -> Result<(), IommuError> {
    let r = Registers(registers);
    let capabilities = r.read64(CAPABILITIES);
    let at = core::ptr::from_ref(tables) as u64;
    let size = core::mem::size_of::<Tables>();
    let reach = 1u64 << (capabilities >> 32 & 0x3f).min(63);
    let highest = windows.iter().map(|w| w.base.saturating_add(WINDOW)).fold(at + size as u64, u64::max);
    if capabilities >> 4 & 0xf != 1 || capabilities & CAP_SV39 == 0 || highest > reach {
        return Err(IommuError::Unsupported);
    }
    if let Some(b) = bypass {
        // SAFETY: this function's contract.
        if unsafe { core::ptr::read_volatile(b.register as *const u32) } & b.windows != 0 {
            return Err(IommuError::Bypassed);
        }
    }
    // Off refuses every request. Whatever used it before, nothing is translated from here until the new tables are in.
    r.set_directory(0, "turning translation off")?;
    r.write32(FCTL, r.read32(FCTL) & !(FCTL_BE | FCTL_GXL));
    if r.read32(FCTL) & (FCTL_BE | FCTL_GXL) != 0 {
        return Err(IommuError::Unsupported);
    }
    tables.build(at, windows, capabilities & CAP_MSI_FLAT != 0)?;
    for (entry, command) in tables.commands.0.chunks_exact_mut(2).zip(COMMANDS) {
        entry[0] = command;
    }
    let commands = core::ptr::from_ref(&tables.commands) as u64;
    let faults = core::ptr::from_ref(&tables.faults) as u64;
    flush(at as usize, size);
    barrier();

    r.set_queue(CQCSR, false, "stopping the command queue")?;
    r.write64(CQB, ppn_field(commands) | COMMANDS_SIZE);
    r.write32(CQT, 0);
    r.set_queue(CQCSR, true, "starting the command queue")?;
    r.set_queue(FQCSR, false, "stopping the fault queue")?;
    r.write64(FQB, ppn_field(faults) | FAULTS_SIZE);
    r.write32(FQH, 0);
    r.set_queue(FQCSR, true, "starting the fault queue")?;

    r.set_directory(ppn_field(at) | DDTP_3LVL, "turning translation on")?;
    let tail = COMMANDS.len() as u32;
    r.write32(CQT, tail);
    wait("forgetting old translations", || r.read32(CQH) == tail)?;
    if r.read32(CQCSR) & QUEUE_ERRORS != 0 {
        return Err(IommuError::Stuck("forgetting old translations"));
    }
    if let Some(Bypass { register, bits, .. }) = bypass {
        // SAFETY: this function's contract.
        unsafe {
            let register = register as *mut u32;
            core::ptr::write_volatile(register, core::ptr::read_volatile(register) & !bits);
            if core::ptr::read_volatile(register) & bits != 0 {
                return Err(IommuError::Stuck("ending the bypass"));
            }
        }
    }
    barrier();
    Ok(())
}

/// A refused request: why (the specification's cause number), whose, and the address it asked for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fault {
    pub cause: u16,
    pub device_id: u32,
    pub address: u64,
}

/// The oldest fault recorded, and how many there are. Only the hostile-driver demo asks.
///
/// # Safety
/// As [`enable`], which must have succeeded with `registers` and `tables`; `flush` must also make the CPU read afresh.
#[allow(dead_code)]
pub unsafe fn first_fault(registers: usize, tables: *const Tables, flush: impl Fn(usize, usize)) -> Option<(Fault, u32)> {
    let count = Registers(registers).read32(FQT) % FAULTS;
    if count == 0 {
        return None;
    }
    // SAFETY: the contract: `tables` is the structure `enable` was given.
    let record = unsafe {
        let faults = core::ptr::addr_of!((*tables).faults);
        flush(faults as usize, PAGE);
        core::ptr::read_volatile(faults.cast::<[u64; 4]>())
    };
    Some((Fault { cause: (record[0] & 0xfff) as u16, device_id: (record[0] >> 40) as u32, address: record[2] }, count))
}

#[cfg(test)]
mod tests {
    use super::*;

    const AT: u64 = 0x1_0234_5000;

    /// What an IOMMU finds for `device_id` at `address`: the specification's walk, over the built tables. `None` is a fault.
    fn translate(t: &Tables, device_id: u32, address: u64, extended: bool) -> Option<u64> {
        let word = |physical: u64| {
            let offset = physical.checked_sub(AT)? as usize;
            t.pages.get(offset / PAGE)?.0.get(offset % PAGE / 8).copied()
        };
        let next = |entry: u64| (entry & VALID != 0).then_some((entry >> 10 & ((1 << 44) - 1)) << 12);
        let (root, middle, context) = directory_indices(device_id, extended);
        let page = next(word(AT + 8 * root as u64)?)?;
        let page = next(word(page + 8 * middle as u64)?)?;
        let context = page + 8 * context as u64;
        // Valid, with nothing optional on, and no second stage.
        assert!(matches!(word(context)?, 0 | 1));
        if word(context)? == 0 {
            return None;
        }
        assert_eq!(word(context + 8)?, 0);
        if extended {
            assert_eq!((4..8).map(|i| word(context + 8 * i).unwrap()).sum::<u64>(), 0);
        }
        let iosatp = word(context + 24)?;
        assert_eq!(iosatp >> 60, 8);
        // Sv39: bits 63 to 39 must equal bit 38.
        if address >> 38 != 0 {
            return None;
        }
        let table = (iosatp & ((1 << 44) - 1)) << 12;
        let table = next(word(table + 8 * (address >> 30))?)?;
        let leaf = word(table + 8 * (address >> 21 & 0x1ff))?;
        (leaf & 0xff == LEAF).then(|| next(leaf).unwrap() + address % WINDOW)
    }

    fn built(windows: &[Window], extended: bool) -> Box<Tables> {
        let mut t = Box::new(Tables::new());
        t.build(AT, windows, extended).unwrap();
        t
    }

    /// The K3's NVMe and 10 Gb Ethernet, and QEMU's first PCI device.
    const IDS: [u32; 3] = [0x0100, 0x2_0100, 0x08];

    #[test]
    fn a_device_reaches_its_window_at_the_same_addresses_and_nothing_else() {
        for extended in [false, true] {
            for device_id in IDS {
                for base in [0, WINDOW, 0x1_0a00_0000, 0x3_0000_0000 - WINDOW, (1 << 38) - WINDOW] {
                    let t = built(&[Window { device_id, base }], extended);
                    for address in [base, base + 0x1234, base + WINDOW - 1] {
                        assert_eq!(translate(&t, device_id, address, extended), Some(address));
                    }
                    let outside = [base.wrapping_sub(1), base + WINDOW, base ^ 1 << 30, base ^ 1 << 37, base | 1 << 38, base | 1 << 63];
                    for address in outside {
                        assert_eq!(translate(&t, device_id, address, extended), None, "{address:#x} with a window at {base:#x}");
                    }
                }
            }
        }
    }

    #[test]
    fn every_other_device_is_refused() {
        for extended in [false, true] {
            let base = 0x1_0a00_0000;
            let t = built(&[Window { device_id: 0x100, base }], extended);
            for device_id in (0..0x400).chain((0..24).map(|bit| 0x100 ^ 1 << bit)).filter(|&id| id != 0x100) {
                assert_eq!(translate(&t, device_id, base, extended), None, "device {device_id:#x}");
            }
        }
    }

    #[test]
    fn two_devices_each_reach_only_their_own() {
        for extended in [false, true] {
            // Neighbours in one directory page, and in different root entries.
            for ids in [(0x100, 0x101), (0x100, 0x2_0100)] {
                let (a, b) = (Window { device_id: ids.0, base: 0x8000_0000 }, Window { device_id: ids.1, base: 0x8020_0000 });
                let t = built(&[a, b], extended);
                assert_eq!(translate(&t, a.device_id, a.base, extended), Some(a.base));
                assert_eq!(translate(&t, b.device_id, b.base, extended), Some(b.base));
                assert_eq!(translate(&t, a.device_id, b.base, extended), None);
                assert_eq!(translate(&t, b.device_id, a.base, extended), None);
            }
        }
    }

    #[test]
    fn a_bad_window_is_refused() {
        let w = |device_id, base| Window { device_id, base };
        let bad: [&[Window]; 6] = [
            &[w(1, 0x1000)],
            &[w(1, 1 << 38)],
            &[w(1, u64::MAX - WINDOW + 1)],
            &[w(1 << 24, 0)],
            &[w(1, 0), w(1, WINDOW)],
            &[w(1, 0), w(2, 0), w(3, 0)],
        ];
        for windows in bad {
            assert_eq!(Tables::new().build(AT, windows, true), Err(IommuError::BadWindow), "{windows:x?}");
        }
    }
}

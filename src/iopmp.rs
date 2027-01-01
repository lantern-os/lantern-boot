//! [RFC-0041](../../lantern-rfcs/rfcs/0041-root-of-trust-on-the-k3.md) step 4: the K3's IOPMP checkers, programmed once by
//! boot, so no device LanternOS doesn't drive can reach memory or another device's registers.
//!
//! A checker sits on a path that bus masters' requests take, and knows each master by a stream ID. Each ID is given memory
//! domains, and each domain is four entries of the checker's table, each a range and what may be done to it. A request no
//! entry allows is refused, so a checker with an empty table refuses everything: what most of these get ([`Policy`]).
//! Nothing here depends on which ID a device has, except that the CPUs are [`CPU_STREAM`] on F2M.
//!
//! - **Nothing can undo it until a reset.** The entries and the IDs' domains are locked, and the enable bit can only be set.
//! - **Where a refused request goes.** Each checker has a "default address", which SpacemiT's OP-TEE points at a spare page;
//!   its reset value is 0. On the paths to memory, [`enable`] points it at a page nothing uses, the sink. The other three
//!   paths may not lead to memory, so they get SpacemiT's addresses. It has no lock, which is one reason F2M, the path to
//!   these registers, is fenced as well.
//! - **The order:** every checker is programmed and read back before any is turned on.
//!
//! The registers' layout is from SpacemiT's OP-TEE (`core/drivers/spacemit_iopmp.c`, `plat-k3/drivers/k3_iopmp*.c`) and the
//! RISC-V IOPMP specification. The device tree doesn't list the checkers, so their addresses are constants.

// Host tests run it against a simulated checker; images without the fence only name the types.
#![cfg_attr(not(target_arch = "riscv64"), allow(dead_code))]

/// Ranges start and end on this: the K3's checkers ignore lower address bits.
pub const GRANULE: u64 = 4096;
/// The CPUs' stream ID on F2M ("ACPU" in SpacemiT's policy).
const CPU_STREAM: usize = 1;
/// The real-time cores' stream ID on INT1, as the firmware leaves it (seen on the board).
const REAL_TIME_STREAM: usize = 0;

/// What a range's masters may do to it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Access {
    Read,
    ReadWrite,
    /// Everything, instruction fetches included: for the CPUs only.
    Any,
}

/// `[base, base + size)`, and what may be done to it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Range {
    pub base: u64,
    pub size: u64,
    pub access: Access,
}

/// Who may reach what through a checker.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Policy {
    /// No one, nothing.
    Nothing,
    /// Every master, the PCIe path's ranges. PCIe and USB share an ID there, so they can't be told apart.
    PciePath,
    /// The real-time cores, their own memory; every other master, nothing. SpacemiT's firmware runs there and manages the
    /// board's power for OpenSBI, so it's kept whole, but kept out of LanternOS's memory.
    RealTimeCores,
    /// The CPUs, everything; every other master, nothing.
    CpusOnly,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Checker {
    pub name: &'static str,
    pub base: usize,
    streams: usize,
    policy: Policy,
    /// Its default address, if not the sink.
    default: Option<u32>,
}

/// A checker on a path to memory.
const fn to_memory(name: &'static str, base: usize, streams: usize, policy: Policy) -> Checker {
    Checker { name, base, streams, policy, default: None }
}

/// A checker on a path to registers, with SpacemiT's default address for it.
const fn to_registers(name: &'static str, base: usize, streams: usize, policy: Policy, default: u32) -> Checker {
    Checker { name, base, streams, policy, default: Some(default) }
}

/// The K3's checkers, in the order they're turned on. The ninth, RISCV at `0xf086_0000`, is in front of the CPUs, and
/// "must remain disabled on K3" (SpacemiT's OP-TEE). HSDMA's registers answer only once [`start_hsdma`] has run.
pub const CHECKERS: [Checker; 8] = [
    // To memory: the UFS, USB, SD, Ethernet, eSPI, UCIe, the security engine, the DMA engine, the real-time cores.
    to_memory("INT1", 0xf082_0000, 16, Policy::RealTimeCores),
    // To memory: the camera and the displays.
    to_memory("INT3", 0xf084_0000, 16, Policy::Nothing),
    // To memory: the GPU, the video and 2D engines, and the debug and trace units.
    to_memory("INT0", 0xf081_0000, 16, Policy::Nothing),
    // To memory: the high-speed DMA engine.
    to_memory("HSDMA", 0xf088_0000, 1, Policy::Nothing),
    // The DMA engine, to devices' registers.
    to_registers("DMA", 0xf087_0000, 1, Policy::Nothing, 0xff80_0000),
    // The real-time cores, to the rest of the chip's registers.
    to_registers("M2F", 0xf080_0000, 1, Policy::Nothing, 0xc087_0000),
    // To memory: PCIe and USB, and the IOMMU's own reads of its tables.
    to_memory("INT2", 0xf083_0000, 16, Policy::PciePath),
    // Everyone, to the real-time cores' side of the chip and the secure blocks: these checkers among them.
    to_registers("F2M", 0xf085_0000, 16, Policy::CpusOnly, 0xc087_0000),
];

/// Why the devices can't be fenced. Boot refuses the machine (RFC-0041).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FenceError {
    /// This checker isn't laid out as the K3's are.
    Unsupported(&'static str),
    /// Something turned this checker on, or locked part of it, before boot did, so its policy isn't boot's.
    AlreadySet(&'static str),
    /// A range that's empty or not in whole granules, or too many; or a sink that isn't a page below 8 GiB.
    BadRange,
    /// This checker didn't keep what was written to it: which part, what was written, and what it read back as.
    Stuck(&'static str, &'static str, u32, u32),
}

/// The registers' bus: the machine's, or a test's.
pub trait Bus {
    fn read(&self, address: usize) -> u32;
    fn write(&mut self, address: usize, value: u32);
}

const HWCFG0: usize = 0x08;
const HWCFG1: usize = 0x0c;
const ENTRY_OFFSET: usize = 0x14;
const MDLCK: usize = 0x40;
const MDLCKH: usize = 0x44;
const ENTRYLCK: usize = 0x4c;
/// The first refused request's record: whether there is one and its kind, its address, and its stream ID.
const ERR_INFO: usize = 0x64;
const ERR_ADDRESS: usize = 0x68;
const ERR_ADDRESS_HIGH: usize = 0x6c;
const ERR_STREAM: usize = 0x70;
/// The default addresses: writes' low and high parts, then reads'.
const DEFAULT: [usize; 4] = [0x210, 0x214, 0x218, 0x21c];
/// Each stream ID's domains, and its lock, one every 0x20.
const SRCMD_EN: usize = 0x1000;
const ENTRIES_AT: usize = 0xa000;

const ENABLE: u32 = 1 << 31;
/// `HWCFG0`'s layout fields: domains of four entries each (format 1), IDs given domains (format 0), and 16 domains.
const LAYOUT_MASK: u32 = 0x3ffe_000f;
const LAYOUT: u32 = 16 << 24 | 3 << 17 | 1;
const ADDRESS_HIGH_PRESENT: u32 = 1 << 30;
const DOMAINS: usize = 16;
const ENTRIES: usize = 64;
const ENTRIES_PER_DOMAIN: usize = ENTRIES / DOMAINS;
const LOCK: u32 = 1;
/// An entry that matches from the entry before's address up to its own.
const TOP_OF_RANGE: u32 = 1 << 3;
/// Two entries a range: where it starts, and where it ends.
const MAX_RANGES: usize = ENTRIES / 2;
/// All a 32-bit bus can address, but its last page: F2M's addresses are 32 bits, so a range can't end at 4 GiB (seen on the
/// board).
const EVERYTHING: [Range; 1] = [Range { base: 0, size: (1 << 32) - GRANULE, access: Access::Any }];

/// The real-time cores' code, heaps and tables, and the page they share with OpenSBI (`rpmi0`): the device tree's
/// reservations from `rcpu0_pwr` to `rpmi0`. OpenSBI's own memory is below it, and LanternOS's above.
const REAL_TIME_MEMORY: [Range; 1] = [Range { base: 0x1_0020_0000, size: 0xc0_4000, access: Access::Any }];

fn entry(index: usize) -> usize {
    ENTRIES_AT + 16 * index
}

/// What a stream ID's `SRCMD_EN` holds: the domains `ranges` ranges take up, and the lock.
fn domains(ranges: usize) -> u32 {
    let n = (2 * ranges).div_ceil(ENTRIES_PER_DOMAIN);
    (((1u64 << n) - 1) as u32) << 1 | LOCK
}

fn permissions(access: Access) -> u32 {
    match access {
        Access::Read => 0b001,
        Access::ReadWrite => 0b011,
        Access::Any => 0b111,
    }
}

impl Checker {
    /// The ranges this checker allows, and whether `stream` may use them.
    fn allows<'a>(&self, pcie: &'a [Range], stream: usize) -> (&'a [Range], bool) {
        match self.policy {
            Policy::Nothing => (&[], false),
            Policy::PciePath => (pcie, true),
            Policy::RealTimeCores => (&REAL_TIME_MEMORY, stream == REAL_TIME_STREAM),
            Policy::CpusOnly => (&EVERYTHING, stream == CPU_STREAM),
        }
    }

    /// Checks the layout, and that nothing has been set that a reset wouldn't have cleared.
    fn inspect(&self, bus: &impl Bus) -> Result<(), FenceError> {
        let at = |offset| bus.read(self.base + offset);
        let layout = at(HWCFG0) & LAYOUT_MASK == LAYOUT
            && at(HWCFG1) as usize == ENTRIES << 16 | self.streams
            && at(ENTRY_OFFSET) as usize == ENTRIES_AT;
        if !layout {
            return Err(FenceError::Unsupported(self.name));
        }
        let locked = (0..self.streams).any(|s| at(SRCMD_EN + 0x20 * s) & LOCK != 0);
        if at(HWCFG0) & ENABLE != 0 || locked || [MDLCK, MDLCKH, ENTRYLCK].iter().any(|&r| at(r) != 0) {
            return Err(FenceError::AlreadySet(self.name));
        }
        Ok(())
    }

    /// Writes one register, and reads it back.
    fn set(&self, bus: &mut impl Bus, offset: usize, value: u32, part: &'static str) -> Result<(), FenceError> {
        bus.write(self.base + offset, value);
        let kept = bus.read(self.base + offset);
        (kept == value).then_some(()).ok_or(FenceError::Stuck(self.name, part, value, kept))
    }

    /// Writes the whole policy, and locks it. The checker stays off.
    fn program(&self, bus: &mut impl Bus, pcie: &[Range], sink: u64) -> Result<(), FenceError> {
        let high = bus.read(self.base + HWCFG0) & ADDRESS_HIGH_PRESENT != 0;
        let (ranges, _) = self.allows(pcie, 0);
        for index in 0..ENTRIES {
            let (address, config) = match ranges.get(index / 2) {
                Some(r) if index % 2 == 0 => (r.base, 0),
                Some(r) => (r.base + r.size, TOP_OF_RANGE | permissions(r.access)),
                None => (0, 0),
            };
            // Addresses are in words: the low register reaches 16 GiB.
            self.set(bus, entry(index), (address >> 2) as u32, "an entry's address")?;
            if high {
                self.set(bus, entry(index) + 4, (address >> 34) as u32, "an entry's high address")?;
            }
            self.set(bus, entry(index) + 8, config, "an entry's permissions")?;
        }
        // SpacemiT's driver puts bit 33 up in the high part, where the specification has bit 34. Below 8 GiB it's 0 in both.
        let default = self.default.map_or(sink, u64::from);
        for (register, value) in DEFAULT.into_iter().zip([(default >> 2) as u32, 0].into_iter().cycle()) {
            self.set(bus, register, value, "the default address")?;
        }
        for stream in 0..self.streams {
            let (ranges, allowed) = self.allows(pcie, stream);
            let value = if allowed { domains(ranges.len()) } else { LOCK };
            self.set(bus, SRCMD_EN + 0x20 * stream, value, "a stream's domains")?;
        }
        self.set(bus, MDLCK, domains(MAX_RANGES), "the domains' lock")?;
        self.set(bus, ENTRYLCK, (ENTRIES as u32) << 1 | LOCK, "the entries' lock")
    }

    /// Turns it on.
    fn turn_on(&self, bus: &mut impl Bus) -> Result<(), FenceError> {
        let config = bus.read(self.base + HWCFG0);
        bus.write(self.base + HWCFG0, config | ENABLE);
        let kept = bus.read(self.base + HWCFG0);
        (kept & ENABLE != 0).then_some(()).ok_or(FenceError::Stuck(self.name, "the enable bit", config | ENABLE, kept))
    }

    /// Forgets the recorded refusal, so the next one is recorded: a checker keeps only the first. Only the fence demo asks.
    #[allow(dead_code)]
    pub fn forget(&self, bus: &mut impl Bus) {
        bus.write(self.base + ERR_INFO, 1);
    }

    /// The first request refused since reset, or since [`Self::forget`]. Only the fence demo asks.
    #[allow(dead_code)]
    pub fn refused(&self, bus: &impl Bus) -> Option<Refused> {
        let at = |offset| bus.read(self.base + offset);
        let info = at(ERR_INFO);
        (info & 1 != 0).then(|| Refused {
            kind: info >> 1 & 3,
            stream: at(ERR_STREAM) & 0xffff,
            address: (at(ERR_ADDRESS) as u64) << 2 | (at(ERR_ADDRESS_HIGH) as u64) << 34,
        })
    }
}

/// A refused request: 1 a read, 2 a write, 3 an instruction fetch; whose; and the address it asked for.
#[allow(dead_code)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Refused {
    pub kind: u32,
    pub stream: u32,
    pub address: u64,
}

/// Programs `checkers` and turns them on. Masters on the PCIe path reach `pcie` and nothing else; every other device
/// reaches nothing. `sink` is a page nothing else uses, for refused requests. `before` is told each checker's name just
/// before it's turned on. On an error the machine mustn't be used: what devices can reach isn't known.
pub fn enable(
    bus: &mut impl Bus,
    checkers: &[Checker],
    pcie: &[Range],
    sink: u64,
    mut before: impl FnMut(&'static str),
) -> Result<(), FenceError> {
    let bad = |r: &Range| r.size == 0 || !r.base.is_multiple_of(GRANULE) || !r.size.is_multiple_of(GRANULE) || r.base.checked_add(r.size).is_none();
    if pcie.len() > MAX_RANGES || pcie.iter().any(bad) || !sink.is_multiple_of(GRANULE) || sink >= 1 << 33 {
        return Err(FenceError::BadRange);
    }
    for c in checkers {
        c.inspect(bus)?;
    }
    for c in checkers {
        c.program(bus, pcie, sink)?;
    }
    for c in checkers {
        before(c.name);
        c.turn_on(bus)?;
    }
    Ok(())
}

/// The high-speed DMA engine's resets and clocks, in the order SpacemiT's OP-TEE releases them, in the DCIU block.
const DCIU: usize = 0xd844_0000;
const HSDMA_ON: [usize; 14] =
    [0x22c, 0x230, 0x238, 0x234, 0x204, 0x208, 0x20c, 0x210, 0x214, 0x218, 0x21c, 0x220, 0x224, 0x228];

/// Takes the high-speed DMA engine out of reset, without which its checker's registers don't answer. It's idle until told
/// what to copy, and nothing tells it.
pub fn start_hsdma(bus: &mut impl Bus) -> Result<(), FenceError> {
    for offset in HSDMA_ON {
        let value = bus.read(DCIU + offset) | 1;
        bus.write(DCIU + offset, value);
        if !(0..1000).any(|_| bus.read(DCIU + offset) & 1 != 0) {
            return Err(FenceError::Stuck("HSDMA", "its clocks and resets", value, bus.read(DCIU + offset)));
        }
    }
    Ok(())
}

/// The machine's own registers.
pub struct Mmio(());

impl Mmio {
    /// # Safety
    /// The machine must be a K3, with its registers reachable at their physical addresses, and nothing else may use the
    /// checkers' or the DCIU's while this exists.
    #[cfg(target_arch = "riscv64")]
    pub unsafe fn new() -> Self {
        Self(())
    }
}

impl Bus for Mmio {
    fn read(&self, address: usize) -> u32 {
        // SAFETY: `new`'s contract; this module only asks for the checkers' and the DCIU's registers.
        unsafe { core::ptr::read_volatile(address as *const u32) }
    }
    fn write(&mut self, address: usize, value: u32) {
        // SAFETY: as `read`. The fence makes each write reach its device before anything after it: these span several.
        unsafe {
            core::ptr::write_volatile(address as *mut u32, value);
            #[cfg(target_arch = "riscv64")]
            core::arch::asm!("fence iorw, iorw", options(nostack));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// The checkers as the specification and the board's probes describe them: unimplemented address bits read as 0, locks
    /// hold, and the enable bit can't be cleared.
    struct Chip {
        registers: HashMap<usize, u32>,
        /// An address whose writes are lost.
        broken: Option<usize>,
    }

    fn of(address: usize) -> Option<(&'static Checker, usize)> {
        CHECKERS.iter().find(|c| (c.base..c.base + 0x1_0000).contains(&address)).map(|c| (c, address - c.base))
    }

    impl Bus for Chip {
        fn read(&self, address: usize) -> u32 {
            self.registers.get(&address).copied().unwrap_or(0)
        }
        fn write(&mut self, address: usize, value: u32) {
            if self.broken == Some(address) {
                return;
            }
            let old = self.read(address);
            let Some((c, offset)) = of(address) else {
                self.registers.insert(address, value);
                return;
            };
            let old_config = self.read(c.base + HWCFG0);
            let entries_locked = (self.read(c.base + ENTRYLCK) >> 1) as usize;
            let new = match offset {
                HWCFG0 => old | value & ENABLE,
                MDLCK | ENTRYLCK if old & LOCK != 0 => old,
                MDLCK | ENTRYLCK => value,
                0x210..=0x21c => value,
                // Writing 1 to the valid bit clears it.
                ERR_INFO => old & !(value & 1),
                // One register an ID: nothing else is there.
                SRCMD_EN..0x1200 if offset % 0x20 != 0 || (offset - SRCMD_EN) / 0x20 >= c.streams => old,
                SRCMD_EN..0x1200 if old & LOCK != 0 => old,
                SRCMD_EN..0x1200 => {
                    let locked = self.read(c.base + MDLCK) & !LOCK;
                    old & locked | value & !locked
                }
                ENTRIES_AT..0xa400 if (offset - ENTRIES_AT) / 16 < entries_locked => old,
                // Without the high registers, an address is 32 bits: 30 of words.
                ENTRIES_AT..0xa400 if offset % 16 == 0 && old_config & ADDRESS_HIGH_PRESENT == 0 => value & 0x3fff_fc00,
                ENTRIES_AT..0xa400 if offset % 16 == 0 => value & !0x3ff,
                ENTRIES_AT..0xa400 => value,
                _ => old,
            };
            self.registers.insert(address, new);
        }
    }

    impl Chip {
        fn new() -> Self {
            let mut registers = HashMap::new();
            for c in &CHECKERS {
                // As read on the board: only some have the high address registers.
                let high = !matches!(c.name, "M2F" | "F2M");
                registers.insert(c.base + HWCFG0, 0x1006_0411 | if high { ADDRESS_HIGH_PRESENT } else { 0 });
                registers.insert(c.base + HWCFG1, 64 << 16 | c.streams as u32);
                registers.insert(c.base + ENTRY_OFFSET, 0xa000);
            }
            Self { registers, broken: None }
        }

        /// Whether `stream`'s request passes: the specification's check. The lowest-numbered matching entry decides.
        fn passes(&self, name: &str, stream: usize, address: u64, need: u32) -> bool {
            let c = CHECKERS.iter().find(|c| c.name == name).unwrap();
            if self.read(c.base + HWCFG0) & ENABLE == 0 {
                return true;
            }
            let mine = self.read(c.base + SRCMD_EN + 0x20 * stream) >> 1;
            let end_of = |i: usize| {
                (self.read(c.base + entry(i)) as u64) << 2 | (self.read(c.base + entry(i) + 4) as u64) << 34
            };
            for i in (0..ENTRIES).filter(|i| mine >> (i / ENTRIES_PER_DOMAIN) & 1 != 0) {
                let config = self.read(c.base + entry(i) + 8);
                let from = if i == 0 { 0 } else { end_of(i - 1) };
                match config >> 3 & 3 {
                    0 => {}
                    1 if (from..end_of(i)).contains(&address) => return config & need == need,
                    1 => {}
                    other => panic!("an entry of kind {other}, which the fence doesn't use"),
                }
            }
            false
        }
    }

    const SINK: u64 = 0x1_0230_0000;
    const TABLES: Range = Range { base: 0x1_0234_5000, size: 0xa000, access: Access::Read };
    const FAULTS: Range = Range { base: 0x1_0234_f000, size: 0x1000, access: Access::ReadWrite };
    /// Past what 32 bits of words' addresses would need on a small board, and below 16 GiB.
    const DISK: Range = Range { base: 0x2_8a00_0000, size: 2 << 20, access: Access::ReadWrite };
    const PCIE: [Range; 3] = [TABLES, FAULTS, DISK];
    const READ: u32 = 1;
    const WRITE: u32 = 2;

    fn fenced() -> Chip {
        let mut chip = Chip::new();
        enable(&mut chip, &CHECKERS, &PCIE, SINK, |_| {}).unwrap();
        chip
    }

    /// Addresses a device might want: memory of every kind, the allowed ranges' edges, and registers.
    fn addresses() -> Vec<u64> {
        let mut all = vec![0, 0x1000, 0x1_0000_0000, 0x1_0200_0000, 0x2_ffff_ffff, 0xd428_29d8, 0xe040_0000, 0xf080_0210, SINK];
        for r in PCIE {
            all.extend([r.base - 1, r.base, r.base + r.size - 1, r.base + r.size, r.base | 1 << 34, r.base ^ 1 << 33]);
        }
        all
    }

    #[test]
    fn devices_not_driven_reach_nothing() {
        let chip = fenced();
        for c in CHECKERS.iter().filter(|c| !matches!(c.name, "INT1" | "INT2" | "F2M")) {
            for stream in 0..c.streams {
                for address in addresses() {
                    assert!(!chip.passes(c.name, stream, address, READ), "{} {stream} {address:#x}", c.name);
                    assert!(!chip.passes(c.name, stream, address, WRITE), "{} {stream} {address:#x}", c.name);
                }
            }
        }
    }

    #[test]
    fn the_pcie_path_reaches_its_ranges_only_and_cant_write_the_iommus_tables() {
        let chip = fenced();
        for stream in 0..16 {
            for address in addresses() {
                let inside = |r: &Range| (r.base..r.base + r.size).contains(&address);
                assert_eq!(chip.passes("INT2", stream, address, READ), PCIE.iter().any(inside), "read {address:#x}");
                assert_eq!(chip.passes("INT2", stream, address, WRITE), inside(&FAULTS) || inside(&DISK), "write {address:#x}");
            }
        }
    }

    #[test]
    fn the_real_time_cores_reach_their_own_memory_and_no_other_device_reaches_any() {
        let chip = fenced();
        let mut all = addresses();
        // OpenSBI's memory, theirs, and LanternOS's.
        let (first, last) = (0x1_0020_0000, 0x1_00e0_3fff);
        all.extend([0x1_000f_ffff, first - 1, first, 0x1_0080_0000, last, last + 1, 0x1_0200_0000]);
        for address in all {
            for stream in 0..16 {
                let want = stream == 0 && (first..=last).contains(&address);
                for need in [READ, WRITE] {
                    assert_eq!(chip.passes("INT1", stream, address, need), want, "{stream} {address:#x}");
                }
            }
        }
    }

    #[test]
    fn with_nothing_to_allow_the_pcie_path_reaches_nothing() {
        let mut chip = Chip::new();
        enable(&mut chip, &CHECKERS, &[], SINK, |_| {}).unwrap();
        assert!(addresses().into_iter().all(|a| !chip.passes("INT2", 0, a, READ) && !chip.passes("INT2", 0, a, WRITE)));
    }

    #[test]
    fn only_the_cpus_reach_the_secure_blocks() {
        let chip = fenced();
        for address in [0, 0xc088_0000, 0xf058_000c, 0xf070_3800, 0xf082_0210, 0xffff_efff] {
            for stream in 0..16 {
                assert_eq!(chip.passes("F2M", stream, address, READ | WRITE | 4), stream == CPU_STREAM, "{stream} {address:#x}");
            }
        }
    }

    #[test]
    fn nothing_written_afterwards_changes_what_passes() {
        let mut chip = fenced();
        let before = chip.registers.clone();
        for c in &CHECKERS {
            for offset in (0..0x200).chain(SRCMD_EN..0x1200).chain(ENTRIES_AT..0xa400).step_by(4) {
                for value in [0, u32::MAX] {
                    chip.write(c.base + offset, value);
                }
            }
        }
        assert_eq!(chip.registers.iter().filter(|(a, v)| before.get(a).copied().unwrap_or(0) != **v).count(), 0);
    }

    #[test]
    fn all_are_programmed_before_any_is_on_and_refusals_go_to_the_sink() {
        let mut names = Vec::new();
        let mut chip = Chip::new();
        enable(&mut chip, &CHECKERS, &PCIE, SINK, |name| names.push(name)).unwrap();
        assert_eq!(names, CHECKERS.map(|c| c.name));
        for c in &CHECKERS {
            let to = match c.name {
                "M2F" | "F2M" => 0xc087_0000,
                "DMA" => 0xff80_0000,
                _ => SINK,
            };
            assert_eq!(DEFAULT.map(|r| chip.read(c.base + r)), [(to >> 2) as u32, 0, (to >> 2) as u32, 0], "{}", c.name);
        }
        // One that can't be programmed leaves every checker off.
        let mut chip = Chip::new();
        chip.broken = Some(CHECKERS[7].base + ENTRYLCK);
        assert_eq!(enable(&mut chip, &CHECKERS, &PCIE, SINK, |_| {}), Err(FenceError::Stuck("F2M", "the entries' lock", 129, 0)));
        assert!(CHECKERS.iter().all(|c| chip.read(c.base + HWCFG0) & ENABLE == 0));
    }

    #[test]
    fn a_register_that_keeps_nothing_is_noticed() {
        let c = CHECKERS[6]; // INT2, whose every kind of register gets a value.
        for offset in [entry(0), entry(1) + 8, DEFAULT[0], DEFAULT[2], SRCMD_EN + 0x1e0, MDLCK, ENTRYLCK, HWCFG0] {
            let mut chip = Chip::new();
            chip.broken = Some(c.base + offset);
            let result = enable(&mut chip, &CHECKERS, &PCIE, SINK, |_| {});
            assert!(matches!(result, Err(FenceError::Stuck("INT2", ..))), "{offset:#x}: {result:?}");
        }
    }

    #[test]
    fn a_checker_already_set_or_laid_out_differently_is_refused_untouched() {
        let c = CHECKERS[0];
        for (offset, value) in [(HWCFG0, 0x5006_0411 | ENABLE), (MDLCK, 2), (ENTRYLCK, 2), (SRCMD_EN + 0x60, LOCK)] {
            let mut chip = Chip::new();
            chip.registers.insert(c.base + offset, value);
            let before = chip.registers.clone();
            assert_eq!(enable(&mut chip, &CHECKERS, &PCIE, SINK, |_| {}), Err(FenceError::AlreadySet("INT1")));
            assert_eq!(chip.registers, before);
        }
        for (offset, value) in [(HWCFG0, 0x5008_0411), (HWCFG1, 64 << 16 | 8), (ENTRY_OFFSET, 0x4000)] {
            let mut chip = Chip::new();
            chip.registers.insert(c.base + offset, value);
            assert_eq!(enable(&mut chip, &CHECKERS, &PCIE, SINK, |_| {}), Err(FenceError::Unsupported("INT1")));
        }
    }

    #[test]
    fn a_bad_range_or_sink_is_refused() {
        let r = |base, size| [Range { base, size, access: Access::Read }];
        for bad in [r(0x800, 0x1000), r(0x1000, 0x800), r(0x1000, 0), r(u64::MAX - 0xfff, 0x1000)] {
            assert_eq!(enable(&mut Chip::new(), &CHECKERS, &bad, SINK, |_| {}), Err(FenceError::BadRange), "{bad:x?}");
        }
        let many = [DISK; MAX_RANGES + 1];
        assert_eq!(enable(&mut Chip::new(), &CHECKERS, &many, SINK, |_| {}), Err(FenceError::BadRange));
        for sink in [SINK + 1, 1 << 33] {
            assert_eq!(enable(&mut Chip::new(), &CHECKERS, &PCIE, sink, |_| {}), Err(FenceError::BadRange));
        }
    }

    #[test]
    fn a_refusal_is_read_as_recorded() {
        let mut chip = fenced();
        let c = CHECKERS[0];
        assert_eq!(c.refused(&chip), None);
        for (offset, value) in [(ERR_INFO, 2 << 1 | 1), (ERR_STREAM, 3), (ERR_ADDRESS, 0x4080_0000), (ERR_ADDRESS_HIGH, 0)] {
            chip.registers.insert(c.base + offset, value);
        }
        assert_eq!(c.refused(&chip), Some(Refused { kind: 2, stream: 3, address: 0x1_0200_0000 }));
        c.forget(&mut chip);
        assert_eq!(c.refused(&chip), None);
    }
}

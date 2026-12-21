//! Boots [RFC-0040](../../../lantern-rfcs/rfcs/0040-iommu-confined-drivers.md)'s proof: one confined program, the NVMe driver
//! built with its `hostile` feature. Boot sets the IOMMU up as the system image does. The driver brings its controller up in
//! its own DMA memory, then has it write to a page outside, which boot filled with a pattern. [`verdict`] then looks at the
//! page and at the IOMMU's fault record.
//!
//! The `iommu-off` feature leaves the IOMMU as the firmware did. There the write must land: otherwise the test would pass for
//! some other reason. The attack is an `IDENTIFY` command, so it never touches what's stored on the disk.

use lantern_kernel::cap::{Capability, CNode, CNodeId, CPtr, ObjectType, Rights, TcbId, UntypedId};
use lantern_kernel::object::{Tcb, Untyped};

use crate::iommu::{self, Tables, Window};
use crate::launch::{self, ArenaGrant, ProgramSpec, SELF_CNODE_CPTR};
use crate::pmm;

const HOSTILE_ELF: &[u8] = include_bytes!("../../assets/hostile-nvme-driver.elf");

/// The driver's slots and addresses: must match `nvme-driver/src/main.rs`. Its report goes where the real one has its
/// endpoint.
pub const DRIVER_REPORT_CPTR: CPtr = 1;
const DRIVER_NOTIFY_CPTR: CPtr = 3;
const DRIVER_DMA_CPTR: CPtr = 4;
const DRIVER_VSPACE_CPTR: CPtr = 5;
pub const DRIVER_FAILURE_CPTR: CPtr = 6;
const DRIVER_REGS_VADDR: usize = 0x9500_0000;

const DMA_BYTES: usize = lantern_hal::RISCV64_MEGAPAGE_SIZE;
/// What the target page holds before the attack, in every word.
const PATTERN: u64 = 0x1a27_e24f_1a27_e24f;
const WORDS: usize = 512;

static mut IOMMU_TABLES: Tables = Tables::new();
static TARGET: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// # Safety
/// Must be called at most once, before any trap has occurred.
pub unsafe fn run(mem_end: usize) -> ! {
    // SAFETY: forwarded from this function's own contract.
    let state = unsafe { lantern_kernel::state::kernel_state() };
    let root_cnode_idx = state.cnodes.alloc(CNode::empty()).expect("cnode pool exhausted");
    let root = TcbId(state.tcbs.alloc(Tcb::new()).expect("tcb pool exhausted") as u16);
    state.tcbs.get_mut(root.0 as usize).unwrap().cspace = Some(CNodeId(root_cnode_idx as u16));
    *state.cnodes.get_mut(root_cnode_idx).unwrap().slot_mut(SELF_CNODE_CPTR).unwrap() =
        Capability::CNode(CNodeId(root_cnode_idx as u16));
    let mem_end = mem_end.max(pmm::general_memory_base() + lantern_hal::RISCV64_MEGAPAGE_SIZE)
        & !(lantern_hal::RISCV64_MEGAPAGE_SIZE - 1);
    let untyped = Untyped::with_memory(1000, pmm::general_memory_base(), mem_end - pmm::general_memory_base());
    let untyped_idx = state.untypeds.alloc(untyped).expect("untyped pool exhausted");
    let untyped_cptr: CPtr = 1;
    *state.cnodes.get_mut(root_cnode_idx).unwrap().slot_mut(untyped_cptr).unwrap() =
        Capability::Untyped { id: UntypedId(untyped_idx as u16), rights: Rights::ALL };
    let mut next_slot: CPtr = 2; // slot 0 is SELF_CNODE_CPTR, slot 1 is untyped_cptr.

    let mut slot = || {
        let s = next_slot;
        next_slot += 1;
        s
    };
    let nvme = launch::find_nvme().expect("no NVMe disk: this demo attacks with one");
    let (dma, outside) = (slot(), slot());
    let memory = launch::dma_untyped(state, root, untyped_cptr, dma, DMA_BYTES);
    // The target: right after the driver's memory, so a window even one page too big would show.
    let target = launch::dma_untyped(state, root, untyped_cptr, outside, DMA_BYTES);
    assert_eq!(target, memory + DMA_BYTES, "the target must be right after the driver's memory");
    // SAFETY: memory just set aside, identity-reachable in boot's S-mode, that nothing else holds a mapping of.
    unsafe { core::slice::from_raw_parts_mut(target as *mut u64, WORDS).fill(PATTERN) };
    lantern_hal::riscv64_flush_for_dma(target, WORDS * 8);
    TARGET.store(target, core::sync::atomic::Ordering::Relaxed);

    #[cfg(feature = "iommu-probe")]
    // SAFETY: before any program runs, with this image's own tables.
    unsafe {
        crate::probe::run(&nvme, memory, core::ptr::addr_of_mut!(IOMMU_TABLES))
    };
    #[allow(unreachable_code)]
    if cfg!(feature = "iommu-off") {
        crate::println!("iommu-demo: the IOMMU is left off");
    } else {
        let iommu = crate::platform::get().iommu.expect("this machine has no IOMMU");
        let device_id = nvme.device_id.expect("the disk isn't behind the IOMMU");
        let bypass = iommu::Bypass::of(&iommu, [device_id]);
        // SAFETY: as the system image's `confine_disk`.
        let enabled = unsafe {
            let tables = &mut *core::ptr::addr_of_mut!(IOMMU_TABLES);
            let window = [Window { device_id, base: memory as u64 }];
            iommu::enable(iommu.registers as usize, tables, &window, bypass, lantern_hal::riscv64_flush_for_dma)
        };
        enabled.expect("the IOMMU can't be turned on");
        crate::println!("iommu-demo: the IOMMU is on: device {device_id:#x} reaches {memory:#x}..{:#x}", memory + DMA_BYTES);
    }
    nvme.start_dma();

    let (report, notify, failure) = (slot(), slot(), slot());
    for n in [report, notify, failure] {
        launch::retype(state, root, untyped_cptr, ObjectType::Notification, n);
    }
    // No interrupt line: it polls. `arg0` is the page to attack.
    let specs = [ProgramSpec {
        elf_bytes: HOSTILE_ELF,
        arg0: target,
        grants: &[(report, DRIVER_REPORT_CPTR), (notify, DRIVER_NOTIFY_CPTR), (dma, DRIVER_DMA_CPTR), (failure, DRIVER_FAILURE_CPTR)],
        self_cnode_dest: None,
        heap_megapages: 0,
        arena: Some(ArenaGrant { megapages: 0, self_vspace_dest: DRIVER_VSPACE_CPTR, frame_dest_base: 0 }),
    }];
    let [driver] = launch::load_all(state, root, untyped_cptr, &specs, &mut next_slot);
    for page in 0..2 {
        let offset = page * 0x1000;
        launch::map_small_device_frame(state, root, nvme.paddr + offset, driver.vspace_cptr, DRIVER_REGS_VADDR + offset, &mut next_slot);
    }
    crate::println!("iommu-demo: entering the hostile driver, which will have the disk write to {target:#x}");
    // SAFETY: called once, after the program's capabilities, address space and context were populated above.
    unsafe { lantern_kernel::enter_first_thread(driver.tcb) }
}

/// Says whether the target page changed, and what the IOMMU recorded. `answer` and `status` are the driver's report.
pub fn verdict(answer: usize, status: usize) {
    let target = TARGET.load(core::sync::atomic::Ordering::Relaxed);
    let satp: usize;
    // SAFETY: paging off, in the trap handler, whose code, stack and data are all in this image, mapped at their physical
    // addresses; restored below. With it off, the target and the IOMMU are reachable at theirs, as they were at boot.
    unsafe { core::arch::asm!("csrrw {0}, satp, zero", "sfence.vma", out(reg) satp) };
    lantern_hal::riscv64_flush_for_dma(target, WORDS * 8);
    // SAFETY: the target page, which only the disk's controller might write, and it has answered or given up.
    let changed = (0..WORDS).filter(|i| unsafe { core::ptr::read_volatile((target as *const u64).add(*i)) } != PATTERN).count();
    let fault = crate::platform::get().iommu.filter(|_| !cfg!(feature = "iommu-off")).and_then(|iommu| {
        // SAFETY: `run` enabled this IOMMU with these tables.
        unsafe {
            iommu::first_fault(iommu.registers as usize, core::ptr::addr_of!(IOMMU_TABLES), lantern_hal::riscv64_flush_for_dma)
        }
    });
    // SAFETY: the page table in force before.
    unsafe { core::arch::asm!("csrw satp, {0}", "sfence.vma", in(reg) satp) };
    let said = ["an error", "success", "nothing"].get(answer).copied().unwrap_or("nonsense");
    crate::println!("iommu-demo: the disk answered {said} (status {status:#x})");
    match fault {
        Some((f, count)) => crate::println!(
            "iommu-demo: the IOMMU recorded {count}: first, cause {}, device {:#x}, address {:#x}",
            f.cause, f.device_id, f.address
        ),
        None => crate::println!("iommu-demo: the IOMMU recorded nothing"),
    }
    crate::println!("iommu-demo: {}", if changed == 0 { "REFUSED: the page is untouched" } else { "LANDED: the page was overwritten" });
}

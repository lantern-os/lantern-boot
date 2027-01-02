//! A unified, data-driven confined-program launcher —
//! [RFC-0018](../../lantern-rfcs/rfcs/0018-confined-execution-port.md)/
//! [ADR-0022](../../lantern-rfcs/adr/0022-confined-service-model-and-call-transport.md)'s
//! Part 1 launcher, replacing the two structurally identical, hand-duplicated
//! loaders `loader.rs` and `broker_demo/loader.rs` used to each carry (see
//! `STATUS.md`'s "Next"). Each binary's own `run()` still does its own
//! demo-specific root/Untyped/CNode bootstrap and mints whatever resources
//! its own demo needs (a plain endpoint here, a `Notification` there) —
//! genuinely different per demo — but "take an ELF, build a VSpace/CNode/Tcb
//! for it, wire in exactly the capabilities it needs, admit it to the
//! scheduler" is identical, and now lives here once.
//!
//! **[`ProgramSpec`] is the launch description**: an ELF image, its `arg0`,
//! the `(root_slot, dest_slot)` grants to `CopyCross` into its CSpace, and
//! (optionally) a slot to grant it a capability to its own CNode. [`load`]
//! loads exactly one program; [`load_all`] is the actual "N programs,
//! data-driven" entry point most callers want — a fixed-size array of specs
//! in, a fixed-size array of the resulting [`TcbId`]s out (this crate has no
//! allocator; `N` is a compile-time launch-description size, not a dynamic
//! list, same discipline `lantern-kernel`'s own fixed-capacity object pools
//! already use — `lantern-kernel/src/limits.rs`).
//!
//! **A segment may now span more than one megapage.** [`load`] loops,
//! retyping and mapping one `FrameMega` per 2 MiB step across
//! `[seg_start, seg_end)` and copying only the file bytes that actually land
//! in each step, rather than the single-Frame-per-segment `assert_eq!` both
//! predecessor loaders carried — a real, if so-far unhit, fragility: either
//! loader would have panicked the instant a loaded binary's segment crossed
//! 2 MiB.
//!
//! **[`map_shared_frame`] is ADR-0022 Part 2**: one 4 KiB `Frame`, mapped
//! read/write into two already-loaded programs' VSpaces at once — the
//! RFC-0019 shared `(runtime, service)` channel. `lantern-kernel`'s `Frame`
//! object used to cap out at exactly one mapping; `MAX_FRAME_MAPPINGS == 2`
//! (`lantern-kernel/src/object.rs`) now allows exactly this case and no more.
//! Neither program needs a capability to the Frame itself — this project's
//! memory model needs none to *use* an already-mapped page (RFC-0008): the
//! launcher (root) retains the one `Capability::Frame` throughout and invokes
//! `Map` on it twice, once per target VSpace; each program just reads/writes
//! its own mapped virtual address, exactly like its stack. [`load`] returns
//! each program's `vspace_cptr` (via [`LoadedProgram`]) so a caller has
//! something to pass here after loading.
//!
//! This module's `load` also gained a per-program **heap** region (an
//! ordinary, non-shared private Frame range, same as the stack) — generalizing
//! "give a loaded program its own scratch memory" beyond just a stack, which
//! every future confined service wants regardless of the shared `Frame`.
//!
//! **[`ArenaGrant`] is RFC-0018 Part 3's "retype `Untyped` → `Frame`,
//! `FrameInvoke::Map`/`Unmap` into the runtime's VSpace at a reserved virtual
//! range" (`rfcs/0018-confined-execution-port.md`'s Part 3 table).** Unlike
//! the stack/heap above, these `FrameMega`s are granted **unmapped** — the
//! program maps/unmaps them itself, on demand, as its own custom-platform
//! `wasmtime_mmap_new`/`wasmtime_munmap` are called
//! (`lantern-runtime/riscv64-probe/src/platform.rs`). That needs two things
//! no earlier grant did: a capability to the program's *own* VSpace (so it
//! can name itself as `FrameInvoke::Map`'s target — the same
//! `self_cnode_dest` "chicken-and-egg... CopyCross" reasoning, sourced from
//! `vspace_cptr` instead of `cnode_cptr`), and the unmapped Frame
//! capabilities themselves. Deliberately **not** an Untyped grant: this
//! kernel has no bounded/sub-Untyped retype (`admin::untyped_retype` rejects
//! `ObjectType::Untyped` as a target), so an Untyped grant would hand the
//! program the *same* unbounded retype authority the launcher itself holds —
//! a real trust-boundary regression the "can an agent use this capability
//! without being unnecessarily trusted?" question (`CLAUDE.md`) rules out. A
//! fixed, launcher-sized pool of pre-retyped Frame capabilities keeps the
//! program's authority bounded exactly the way every other grant in this
//! module already is, while still exercising the real `FrameInvoke::Map`/
//! `Unmap` syscalls from inside the confined program itself, on demand.

use lantern_hal::TrapFrame;
use lantern_kernel::admin;
use lantern_kernel::cap::{Capability, CPtr, ObjectType, Rights, TcbId, UntypedId};
use lantern_kernel::cnode;
use lantern_kernel::frame::{self as frame_invoke, LABEL_MAP};
use lantern_kernel::object::{SavedContext, Untyped};
use lantern_kernel::state::KernelState;

use crate::elf;

/// Where every loaded program's own stack gets mapped — arbitrary, just
/// required not to collide with any loaded ELF's own linked address range.
/// Both predecessor loaders hardcoded this identically; kept as the one
/// shared convention.
pub const STACK_VADDR: usize = 0x8600_0000;

/// Where a loaded program's optional heap (see [`ProgramSpec::heap_megapages`])
/// gets mapped — one megapage above the stack, so the two never collide
/// regardless of how large either grows within its own reserved range.
pub const HEAP_VADDR: usize = STACK_VADDR + lantern_hal::RISCV64_MEGAPAGE_SIZE;

/// Where a loaded program's optional arena `Frame` pool (see [`ArenaGrant`])
/// gets *reserved* — the program itself chooses when/whether to map each
/// megapage within this range. Fixed well clear of [`HEAP_VADDR`]'s own
/// growth (16 megapages above it) rather than computed from any one spec's
/// `heap_megapages`, so a spec's heap size can change without silently
/// moving this. `#[allow(dead_code)]`: this module is compiled fresh into
/// each binary that shares it via `#[path]` (same convention as [`mint`]'s
/// identical note) — the *value* is what every `arena`-granted program's own
/// platform code must duplicate (`riscv64-probe/src/platform.rs`'s own
/// `ARENA_VADDR`), never read by `launch.rs` itself, so only serves as the
/// one documented source of truth.
#[allow(dead_code)]
pub const ARENA_VADDR: usize = HEAP_VADDR + 16 * lantern_hal::RISCV64_MEGAPAGE_SIZE;

/// Where a loaded program's optional signed guest package (see
/// [`ProgramSpec::package`]) gets mapped, read-only — clear of the arena's
/// 16-megapage range above [`ARENA_VADDR`] and below the RFC-0019 shared
/// `Frame`s at `0x9000_0000`. Same "documented contract, duplicated by the
/// program" status as [`ARENA_VADDR`]: `lantern-runtime/confined-runtime`'s
/// `PACKAGE_VADDR` must match.
pub const PACKAGE_VADDR: usize = 0x8c00_0000;

pub const PERM_R: usize = 1 << 0;
pub const PERM_W: usize = 1 << 1;
pub const PERM_X: usize = 1 << 2;
pub const PERM_U: usize = 1 << 3;

fn round_down(addr: usize, align: usize) -> usize {
    addr & !(align - 1)
}

fn round_up(addr: usize, align: usize) -> usize {
    (addr + align - 1) & !(align - 1)
}

/// One program to load — see the module doc.
pub struct ProgramSpec<'a> {
    pub elf_bytes: &'a [u8],
    pub arg0: usize,
    /// `(root_slot, dest_slot)` pairs — each `CopyCross`'d from `root`'s own
    /// CSpace slot `root_slot` into this program's own CSpace slot
    /// `dest_slot`.
    pub grants: &'a [(CPtr, CPtr)],
    /// If `Some(slot)`, additionally grants this program a capability to its
    /// own CNode at that slot — **not** expressible as an ordinary `grants`
    /// entry, since the source (root's own freshly retyped CNode capability
    /// naming the very CNode being constructed) doesn't exist until partway
    /// through [`load`]. See `broker_demo/loader.rs`'s original doc for the
    /// full reasoning (unchanged, just relocated here).
    pub self_cnode_dest: Option<CPtr>,
    /// If nonzero, this program additionally gets `heap_megapages` contiguous
    /// `FrameMega`s mapped read/write at [`HEAP_VADDR`] — ordinary private
    /// memory, not shared with anything (see the module doc's "still out of
    /// scope" note for why this isn't the RFC-0019 shared `Frame`).
    pub heap_megapages: usize,
    /// If `Some`, this program additionally gets a bounded pool of *unmapped*
    /// `FrameMega` capabilities plus a capability to its own VSpace, so it
    /// can `FrameInvoke::Map`/`Unmap` them itself — see [`ArenaGrant`] and
    /// the module doc.
    pub arena: Option<ArenaGrant>,
}

/// See the module doc's `ArenaGrant` paragraph.
pub struct ArenaGrant {
    /// How many (initially unmapped) `FrameMega`s to retype and grant, at
    /// consecutive `frame_dest_base..` slots in the program's own CSpace.
    pub megapages: usize,
    /// The program's own CSpace slot to grant a capability to *its own*
    /// VSpace at.
    pub self_vspace_dest: CPtr,
    /// The first of `megapages` consecutive destination slots for the
    /// granted (unmapped) Frame capabilities.
    pub frame_dest_base: CPtr,
}

/// `lantern_abi::grant::GRANTER_BADGE` (RFC-0020): what the launcher mints onto
/// the launch binder's copy of a service endpoint. This crate doesn't link
/// `lantern-abi`, so this has to match by hand; a mismatch fails closed.
#[allow(dead_code)]
pub const GRANTER_BADGE: u64 = (1 << 56) - 1;
/// `virt.flash1` (RFC-0022), and where its first megapage is mapped in `policy-store` alone. Must
/// match `lantern-shell/policy-store/src/main.rs`'s `FLASH_VADDR`.
#[allow(dead_code)]
pub const POLICY_FLASH_PADDR: usize = 0x2200_0000;
#[allow(dead_code)]
pub const POLICY_FLASH_VADDR: usize = 0x9400_0000;
/// `policy-store`'s capability slots (`lantern-shell/policy-store/src/main.rs`).
#[allow(dead_code)]
pub const POLICY_STORE_ENDPOINT_CPTR: CPtr = 1;
/// `lantern-shell/launch-binder/src/main.rs`'s `POLICY_STORE_CPTR`.
#[allow(dead_code)]
pub const BINDER_POLICY_STORE_CPTR: CPtr = 8;
/// `lantern_abi::grant::CONTROL_BADGE` (RFC-0021): what the launcher mints onto the
/// binder-endpoint copy held by whoever may list and revoke its grants.
#[allow(dead_code)]
pub const CONTROL_BADGE: u64 = (1 << 56) - 1;
/// Must match `lantern-shell/grant-control/src/main.rs`'s own constants.
#[allow(dead_code)]
pub const GRANT_CONTROL_CONTROL_CPTR: CPtr = 1;
#[allow(dead_code)]
pub const GRANT_CONTROL_STRANGER_CPTR: CPtr = 2;
#[allow(dead_code)]
pub const GRANT_CONTROL_REQUEST_CPTR: CPtr = 5;
#[allow(dead_code)]
pub const GRANT_CONTROL_DONE_CPTR: CPtr = 6;
#[allow(dead_code)]
pub const GRANT_CONTROL_READER_CPTR: CPtr = 7;
/// `lantern_abi::policy::READER_BADGE` (RFC-0024): the audit log's read-only capability.
#[allow(dead_code)]
pub const READER_BADGE: u64 = (1 << 56) - 1;
/// `lantern_abi::policy::{KEYSTORE,STORE}_WRITER_BADGE` (RFC-0025): each service's append-only capability to
/// the audit log, limited by the store to records of use, under that service's own interface.
#[allow(dead_code)]
pub const KEYSTORE_WRITER_BADGE: u64 = READER_BADGE - 1;
#[allow(dead_code)]
pub const STORE_WRITER_BADGE: u64 = READER_BADGE - 2;
/// `lantern_abi::policy::INFERENCE_WRITER_BADGE` (RFC-0034).
#[allow(dead_code)]
pub const INFERENCE_WRITER_BADGE: u64 = READER_BADGE - 3;
/// Where an audited service finds that capability: `keystore-service`'s and `store-service`'s `AUDIT_CPTR`.
#[allow(dead_code)]
pub const SERVICE_AUDIT_CPTR: CPtr = 5;
/// `lantern_abi::grant::AUDITED`: an `arg0` flag telling a service to record every use of a grant first.
#[allow(dead_code)]
pub const AUDITED: usize = 1 << 9;
/// The policy store's `arg0`: its per-grant quota of operation records, where 0 means
/// `lantern_abi::policy::USE_QUOTA`. Only `binder-matrix.sh` lowers it, through the `audit-quota-test` feature.
#[allow(dead_code)]
pub const POLICY_STORE_QUOTA: usize = if cfg!(feature = "audit-quota-test") { 1 } else { 0 };
/// `lantern_crypto::KeyOps::SIGN` and `lantern_filesystem::FileOps::{READ, WRITE}`'s bits. This
/// crate depends on neither.
#[allow(dead_code)]
pub const KEY_OP_SIGN: usize = 1 << 2;
#[allow(dead_code)]
pub const FILE_OPS_READ_WRITE: usize = 0b11;
/// `lantern_abi::grant::BINDER_LAUNCHED`: an `arg0` flag telling a service it
/// grants only over `GRANT`, never to its first caller.
#[allow(dead_code)]
pub const BINDER_LAUNCHED: usize = 1 << 8;
/// `lantern_abi::grant::WITH_CONSENT` (RFC-0026): an `arg0` flag for the binder and the runtime in the interactive
/// system. A person decides each grant, at a console only the shell reaches.
#[allow(dead_code)]
pub const WITH_CONSENT: usize = 1 << 40;
/// With consent, the binder's slots for the shell's notification (badged `ASK`) and its own answer notification, and
/// where the consent `Frame` sits in the binder and the shell. Must match `launch-binder` and `shell`.
#[allow(dead_code)]
pub const BINDER_SHELL_ASK_CPTR: CPtr = 9;
#[allow(dead_code)]
pub const BINDER_ANSWER_CPTR: CPtr = 10;
/// RFC-0028: the binder's `Deadline`, its answer notification badged `TIMED_OUT`, and the shell's notification badged
/// `ASK_DONE` and `ASK_CANCELLED`. Must match `launch-binder`.
#[allow(dead_code)]
pub const BINDER_DEADLINE_CPTR: CPtr = 11;
#[allow(dead_code)]
pub const BINDER_ANSWER_TIMED_OUT_CPTR: CPtr = 12;
#[allow(dead_code)]
pub const BINDER_SHELL_DONE_CPTR: CPtr = 13;
#[allow(dead_code)]
pub const BINDER_SHELL_CANCELLED_CPTR: CPtr = 14;
/// The binder's `arg0` bits for its consent limit in seconds: 0 is the default, 60. Only `console-matrix.sh` lowers it, to
/// 2, through the `consent-limit-test` feature. It can only lower it.
#[allow(dead_code)]
pub const BINDER_CONSENT_LIMIT: usize = if cfg!(feature = "consent-limit-test") { 2 << 48 } else { 0 };
#[allow(dead_code)]
pub const CONSENT_VADDR: usize = 0x9000_0000;
/// The launch binder's capability slots (`lantern-shell/launch-binder/src/main.rs`).
#[allow(dead_code)]
pub const BINDER_ENDPOINT_CPTR: CPtr = 1;
#[allow(dead_code)]
pub const BINDER_KEYSTORE_GRANTER_CPTR: CPtr = 2;
#[allow(dead_code)]
pub const BINDER_STORE_GRANTER_CPTR: CPtr = 3;
/// The launch binder's heap, in `FrameMega`s (its `HEAP_LEN`).
#[allow(dead_code)]
pub const BINDER_HEAP_MEGAPAGES: usize = 1;

/// Root's own CNode capability slot, in its own CSpace — every caller of this
/// module uses slot 0 for it, by convention established when `loader.rs`
/// first needed to name itself as `CopyCross`'s source-CNode argument.
pub const SELF_CNODE_CPTR: CPtr = 0;

/// What [`load`] hands back: the new program's [`TcbId`] (to `make_ready` or
/// `enter_first_thread`) and its `vspace_cptr` (in `root`'s own CSpace) — the
/// latter needed only by a caller that goes on to [`map_shared_frame`] this
/// program into a shared channel with another one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LoadedProgram {
    pub tcb: TcbId,
    pub vspace_cptr: CPtr,
}

/// Retypes one object from `untyped_cptr` (in `root`'s own CSpace, per
/// `admin::untyped_retype`'s contract) into `root`'s CSpace at `dest`, and
/// returns the resulting capability. Panics on failure — trusted, privileged
/// boot-time setup with a hardcoded, generously sized budget/memory range; a
/// failure here is a configuration bug worth an immediate, loud failure, not
/// a silently misconfigured system (ADR-0008's "no syscall panics" rule
/// governs real syscalls reachable from unprivileged code, not this).
pub fn retype(state: &mut KernelState, root: TcbId, untyped_cptr: CPtr, object_type: ObjectType, dest: CPtr) -> Capability {
    let mut frame = TrapFrame::zeroed();
    frame.set_mr(1, object_type as usize);
    frame.set_mr(2, dest);
    admin::untyped_retype(state, root, untyped_cptr, &mut frame).expect("launcher retype must succeed");
    let cspace = state.tcbs.get(root.0 as usize).unwrap().cspace.unwrap();
    state.cnodes.get(cspace.0 as usize).unwrap().get(dest).unwrap()
}

/// Carves a child `Untyped` of `bytes` (a multiple of 2 MiB) from `untyped_cptr` into `dest`
/// ([RFC-0030](../../lantern-rfcs/rfcs/0030-process-lifecycle-faults-and-reclamation.md)): memory a program can build
/// from, and `Reset`, without reaching anything the launcher made from the rest.
#[allow(dead_code)]
pub fn retype_untyped(state: &mut KernelState, root: TcbId, untyped_cptr: CPtr, dest: CPtr, bytes: usize) {
    let mut frame = TrapFrame::zeroed();
    frame.set_mr(1, ObjectType::Untyped as usize);
    frame.set_mr(2, dest);
    frame.set_mr(3, bytes);
    admin::untyped_retype(state, root, untyped_cptr, &mut frame).expect("launcher retype must succeed");
}

/// [`retype`], for a Frame of ordinary memory. Since
/// [RFC-0030](../../lantern-rfcs/rfcs/0030-process-lifecycle-faults-and-reclamation.md) the kernel zeroes every RAM Frame
/// when it's retyped, through its direct map, so nothing here clears it. A program's BSS relies on that, and RAM's power-on
/// contents would otherwise be visible: `scripts/dirty-ram.sh` checks it, since QEMU's own RAM starts zeroed.
pub fn retype_frame(state: &mut KernelState, root: TcbId, untyped_cptr: CPtr, object_type: ObjectType, dest: CPtr) -> Capability {
    let capability = retype(state, root, untyped_cptr, object_type, dest);
    assert!(matches!(capability, Capability::Frame { .. }), "expected a Frame capability");
    capability
}

/// Mints an attenuated copy of `root`'s own capability at `src` (in its own
/// CSpace) into `dest` (also its own CSpace), with `rights`/`badge` — a real
/// `CNodeInvoke::Mint`, via [`SELF_CNODE_CPTR`], same trust tier as [`retype`].
/// `#[allow(dead_code)]`: this module is compiled fresh into each binary that
/// shares it via `#[path]` (same convention as `elf.rs`/`fdt.rs`), and only
/// `loader.rs`'s demo badges its own endpoint this way — `broker_demo/loader.rs`
/// mints nothing itself (`lantern_capabilities::Broker` does its own minting,
/// confined, over `Abi`).
#[allow(dead_code)]
pub fn mint(state: &mut KernelState, root: TcbId, src: CPtr, dest: CPtr, rights: Rights, badge: u64) {
    let packed = ((badge as usize) << 8) | rights.bits() as usize;
    let mut frame = TrapFrame::zeroed();
    frame.set_tag(lantern_hal::MessageTag { label: cnode::LABEL_MINT, length: 0, extra_caps: 0, flags: 0 });
    frame.set_mr(1, src);
    frame.set_mr(2, dest);
    frame.set_mr(3, packed);
    cnode::invoke(state, root, SELF_CNODE_CPTR, &mut frame).expect("launcher mint must succeed");
}

/// Copies the capability at `source_slot` in the CNode named by
/// `source_cnode` (a CPtr in `root`'s own CSpace) into `dest_slot` of the
/// CNode named by `dest_cnode` (also a CPtr in `root`'s own CSpace) — a real
/// `CNodeInvoke::CopyCross`
/// ([RFC-0010](../../lantern-rfcs/rfcs/0010-cross-process-capability-transfer-and-brokering.md)).
pub fn copy_cross(state: &mut KernelState, root: TcbId, source_cnode: CPtr, source_slot: CPtr, dest_cnode: CPtr, dest_slot: CPtr) {
    let mut frame = TrapFrame::zeroed();
    frame.set_tag(lantern_hal::MessageTag { label: cnode::LABEL_COPY_CROSS, length: 0, extra_caps: 0, flags: 0 });
    frame.set_mr(1, source_cnode);
    frame.set_mr(2, source_slot);
    frame.set_mr(3, dest_slot);
    cnode::invoke(state, root, dest_cnode, &mut frame).expect("launcher copy_cross must succeed");
}

/// Clears `slot` in `root`'s own CSpace — a real `CNodeInvoke::Delete`, same
/// trust tier as [`retype`]. Only drops this one capability; the object it
/// named is untouched (this kernel has no reclaim).
pub fn delete(state: &mut KernelState, root: TcbId, slot: CPtr) {
    let mut frame = TrapFrame::zeroed();
    frame.set_tag(lantern_hal::MessageTag { label: cnode::LABEL_DELETE, length: 0, extra_caps: 0, flags: 0 });
    frame.set_mr(1, slot);
    cnode::invoke(state, root, SELF_CNODE_CPTR, &mut frame).expect("launcher delete must succeed");
}

/// The most megapages an interrupt controller's registers may span in the kernel template: QEMU's PLIC takes 3.
const MAX_INTC_MEGAPAGES: u64 = 4;

/// Maps `frame_cptr` (in `root`'s CSpace) into `vspace_cptr`'s (also `root`'s
/// CSpace) VSpace at `vaddr`, with `perms` (see `PERM_*` above).
pub fn map(state: &mut KernelState, root: TcbId, frame_cptr: CPtr, vspace_cptr: CPtr, vaddr: usize, perms: usize) {
    let mut invoke_frame = TrapFrame::zeroed();
    invoke_frame.set_tag(lantern_hal::MessageTag { label: LABEL_MAP, length: 0, extra_caps: 0, flags: 0 });
    invoke_frame.set_mr(1, vspace_cptr);
    invoke_frame.set_mr(2, vaddr);
    invoke_frame.set_mr(3, perms);
    frame_invoke::invoke(state, root, frame_cptr, &mut invoke_frame).expect("launcher map must succeed");
}

/// Gives the kernel, once, the S-mode-only mappings every VSpace needs
/// ([RFC-0030](../../lantern-rfcs/rfcs/0030-process-lifecycle-faults-and-reclamation.md)): both kernel megapages, the
/// UART's, the PLIC's two, and the direct map of RAM. From then on, the kernel puts them into every VSpace it retypes,
/// whether boot code or a confined launcher asked: this module no longer writes kernel mappings into page tables itself.
pub fn register_kernel_template(state: &mut KernelState) {
    if !state.kernel_template.is_empty() {
        return;
    }
    let kernel_flags = lantern_hal::Riscv64PteFlags::READ
        .union(lantern_hal::Riscv64PteFlags::WRITE)
        .union(lantern_hal::Riscv64PteFlags::EXECUTE);
    let mmio_flags = lantern_hal::Riscv64PteFlags::READ.union(lantern_hal::Riscv64PteFlags::WRITE);
    let mega = lantern_hal::RISCV64_MEGAPAGE_SIZE;
    let platform = crate::platform::get();
    // This image's two megapages, where the firmware put it (`linker.ld`): the trap vector, kernel dispatch and the
    // `sret` cold-start path need them mapped once a program's own table is active, since RISC-V traps don't switch
    // page tables.
    let kernel = crate::platform::kernel_base();
    let mut add = |base: usize, flags| {
        assert!(lantern_kernel::vspace::add_kernel_megapage(state, base, base, flags), "kernel template full");
    };
    add(kernel, kernel_flags);
    add(kernel + mega, kernel_flags);
    // Boot's console UART, from the device tree (RFC-0039).
    add(platform.uart.base as usize & !(mega - 1), mmio_flags);
    // RFC-0027/RFC-0039: the interrupt controller's registers, for the kernel's interrupt path.
    let (intc_base, intc_size) = match platform.intc {
        crate::platform::Intc::Plic { base, size, .. } => (base, size),
        crate::platform::Intc::Aia { aplic_base, aplic_size, .. } => (aplic_base, aplic_size),
    };
    let first = intc_base & !(mega as u64 - 1);
    let count = (intc_base + intc_size - first).div_ceil(mega as u64);
    assert!(count <= MAX_INTC_MEGAPAGES, "the interrupt controller spans too much to map");
    for i in 0..count {
        add((first + i * mega as u64) as usize, mmio_flags);
    }
    assert!(lantern_kernel::vspace::install_direct_map(state), "no page tables for the direct map");
}

/// Loads `spec.elf_bytes` into a fresh VSpace and TCB, wires in every
/// capability `spec.grants`/`spec.self_cnode_dest` name, maps a stack (and
/// optionally a heap), then admits it to the scheduler. `root`/`untyped_cptr`
/// are the launcher's own privileged identity; `next_slot` hands out fresh
/// CSpace slots in `root`'s own CNode for this program's retyped objects
/// (VSpace/Frames/CNode/Tcb/SchedContext all transiently live there).
pub fn load(state: &mut KernelState, root: TcbId, untyped_cptr: CPtr, spec: &ProgramSpec, next_slot: &mut CPtr) -> LoadedProgram {
    let header = elf::parse_header(spec.elf_bytes).expect("loaded ELF must parse");

    let vspace_cptr = *next_slot;
    *next_slot += 1;
    register_kernel_template(state);
    let Capability::VSpace { .. } = retype(state, root, untyped_cptr, ObjectType::VSpace, vspace_cptr) else {
        panic!("expected a VSpace capability");
    };

    let mega = lantern_hal::RISCV64_MEGAPAGE_SIZE;

    /// Generous for a small, hand-linked demo binary: a handful of segments
    /// (.text/.rodata/.data), each at most a couple of megapages.
    const MAX_PROGRAM_MEGAPAGES: usize = 8;

    fn segment_perms(ph: &elf::ProgramHeader) -> usize {
        let mut perms = PERM_U;
        if ph.flags & elf::PF_R != 0 {
            perms |= PERM_R;
        }
        if ph.flags & elf::PF_W != 0 {
            perms |= PERM_W;
        }
        if ph.flags & elf::PF_X != 0 {
            perms |= PERM_X;
        }
        perms
    }

    // Pass 1: the *set* of unique megapages this ELF's segments touch, each
    // with the union of every segment's own permission bits that lands in
    // it. Two segments sharing one megapage is real and common (a small
    // binary's .text and .rodata are often only a few KiB apart, well within
    // the same 2 MiB page) — mapping the same virtual address twice would
    // fail (`FrameInvoke::Map` refuses re-mapping an occupied address), and
    // mapping it once under only the *first* segment's permissions could
    // under-permission whatever the second segment needed.
    let mut megapage_vaddr = [0usize; MAX_PROGRAM_MEGAPAGES];
    let mut megapage_perms = [0usize; MAX_PROGRAM_MEGAPAGES];
    let mut megapage_count = 0usize;
    for i in 0..header.phnum {
        let Some(ph) = elf::program_header(spec.elf_bytes, &header, i).expect("loaded ELF program header") else {
            continue; // A harmless-to-skip segment type (elf.rs's module doc).
        };
        let seg_start = round_down(ph.vaddr as usize, mega);
        let seg_end = round_up(ph.vaddr as usize + ph.memsz as usize, mega);
        let perms = segment_perms(&ph);

        let mut v = seg_start;
        while v < seg_end {
            match megapage_vaddr[..megapage_count].iter().position(|&mv| mv == v) {
                Some(idx) => megapage_perms[idx] |= perms,
                None => {
                    assert!(
                        megapage_count < MAX_PROGRAM_MEGAPAGES,
                        "loaded ELF needs more distinct megapages than this loader's fixed table"
                    );
                    megapage_vaddr[megapage_count] = v;
                    megapage_perms[megapage_count] = perms;
                    megapage_count += 1;
                }
            }
            v += mega;
        }
    }

    // Pass 2: retype and map exactly one `FrameMega` per unique megapage
    // (not one per segment — see pass 1), with its unioned permissions.
    let mut megapage_paddr = [0usize; MAX_PROGRAM_MEGAPAGES];
    for slot in 0..megapage_count {
        let frame_cptr = *next_slot;
        *next_slot += 1;
        let Capability::Frame { id: frame_id, .. } =
            retype_frame(state, root, untyped_cptr, ObjectType::FrameMega, frame_cptr)
        else {
            panic!("expected a Frame capability");
        };
        megapage_paddr[slot] = state.frames.get(frame_id.0 as usize).unwrap().paddr;
        map(state, root, frame_cptr, vspace_cptr, megapage_vaddr[slot], megapage_perms[slot]);
    }

    // Pass 3: copy each segment's file bytes into whichever already-mapped
    // megapage(s) it overlaps, at the right offset within each.
    for i in 0..header.phnum {
        let Some(ph) = elf::program_header(spec.elf_bytes, &header, i).expect("loaded ELF program header") else {
            continue;
        };
        let seg_start = round_down(ph.vaddr as usize, mega);
        let seg_end = round_up(ph.vaddr as usize + ph.memsz as usize, mega);
        let file_start = ph.vaddr as usize;
        let file_end = file_start + ph.filesz as usize;

        let mut v = seg_start;
        while v < seg_end {
            let idx = megapage_vaddr[..megapage_count]
                .iter()
                .position(|&mv| mv == v)
                .expect("every segment megapage was recorded in pass 1");
            let paddr = megapage_paddr[idx];

            // Copy only the file bytes that actually land within this step's
            // byte range; anything outside `[file_start, file_end)` (BSS, or
            // simply a step this segment's `filesz` doesn't reach) is left as
            // the zeroes [`retype_frame`] left there.
            let step_end = v + mega;
            let copy_start = v.max(file_start);
            let copy_end = step_end.min(file_end);
            if copy_start < copy_end {
                let within_frame = copy_start - v;
                let file_offset = ph.offset as usize + (copy_start - file_start);
                // SAFETY: `paddr` names a Frame retyped in pass 2 above,
                // exclusively owned by this launcher, and cleared by
                // [`retype_frame`] — identity-mapped
                // in *this* (the launcher's own) address space, since it came
                // from the shared kernel megapage's identity-mapped range.
                // Two segments sharing a megapage write disjoint byte ranges
                // within it (their own `[file_start, file_end)`), never the
                // same bytes twice.
                unsafe {
                    let dst = (paddr + within_frame) as *mut u8;
                    let src = &spec.elf_bytes[file_offset..file_offset + (copy_end - copy_start)];
                    core::ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len());
                }
            }
            v += mega;
        }
    }

    let stack_cptr = *next_slot;
    *next_slot += 1;
    let Capability::Frame { .. } = retype_frame(state, root, untyped_cptr, ObjectType::FrameMega, stack_cptr) else {
        panic!("expected a Frame capability");
    };
    map(state, root, stack_cptr, vspace_cptr, STACK_VADDR, PERM_R | PERM_W | PERM_U);
    let stack_top = STACK_VADDR + mega;

    for i in 0..spec.heap_megapages {
        let heap_cptr = *next_slot;
        *next_slot += 1;
        let Capability::Frame { .. } = retype_frame(state, root, untyped_cptr, ObjectType::FrameMega, heap_cptr) else {
            panic!("expected a Frame capability");
        };
        map(state, root, heap_cptr, vspace_cptr, HEAP_VADDR + i * mega, PERM_R | PERM_W | PERM_U);
    }

    let cnode_cptr = *next_slot;
    *next_slot += 1;
    let Capability::CNode(_) = retype(state, root, untyped_cptr, ObjectType::CNode, cnode_cptr) else {
        panic!("expected a CNode capability");
    };
    for &(root_slot, dest_slot) in spec.grants {
        copy_cross(state, root, SELF_CNODE_CPTR, root_slot, cnode_cptr, dest_slot);
    }
    if let Some(dest_slot) = spec.self_cnode_dest {
        // Source: root's own CNode (SELF_CNODE_CPTR), slot `cnode_cptr` --
        // which holds the `Capability::CNode` this function just retyped,
        // naming the *new* program's own CNode. Copying that into the new
        // program's own `dest_slot` gives it a real capability to itself.
        copy_cross(state, root, SELF_CNODE_CPTR, cnode_cptr, cnode_cptr, dest_slot);
    }
    if let Some(arena) = &spec.arena {
        // One root scratch slot for every Frame this program gets but root keeps
        // no capability to: retype, hand over, then drop root's own copy. The
        // launcher has no use for those capabilities afterwards (least
        // privilege), and reusing the slot keeps them from eating root's fixed
        // `CNODE_SLOTS`. `Delete` only clears the slot — the Frame object lives
        // on (no reclaim in this kernel).
        let scratch_cptr = *next_slot;
        *next_slot += 1;
        // The program's own VSpace, so it can invoke `FrameInvoke::Map`/
        // `Unmap` naming itself — same "source doesn't exist until partway
        // through `load`... CopyCross" reasoning as `self_cnode_dest` just
        // above, just sourced from `vspace_cptr` instead of `cnode_cptr`.
        copy_cross(state, root, SELF_CNODE_CPTR, vspace_cptr, cnode_cptr, arena.self_vspace_dest);
        for i in 0..arena.megapages {
            let Capability::Frame { .. } = retype_frame(state, root, untyped_cptr, ObjectType::FrameMega, scratch_cptr) else {
                panic!("expected a Frame capability");
            };
            // Deliberately no `map` call here — granted unmapped; the
            // program itself decides when/where within `ARENA_VADDR` to map
            // each one (see the module doc).
            copy_cross(state, root, SELF_CNODE_CPTR, scratch_cptr, cnode_cptr, arena.frame_dest_base + i);
            delete(state, root, scratch_cptr);
        }
    }
    let sched_cptr = *next_slot;
    *next_slot += 1;
    let Capability::SchedContext { .. } = retype(state, root, untyped_cptr, ObjectType::SchedContext, sched_cptr) else {
        panic!("expected a SchedContext capability");
    };

    let tcb_cptr = *next_slot;
    *next_slot += 1;
    let Capability::Tcb { id: tcb_id, .. } = retype(state, root, untyped_cptr, ObjectType::Tcb, tcb_cptr) else {
        panic!("expected a Tcb capability");
    };
    {
        let tcb = state.tcbs.get_mut(tcb_id.0 as usize).unwrap();
        tcb.context = SavedContext::initial(header.entry as usize, stack_top, spec.arg0);
    }

    let mut configure_frame = TrapFrame::zeroed();
    configure_frame.set_mr(1, cnode_cptr);
    configure_frame.set_mr(2, sched_cptr);
    configure_frame.set_mr(3, vspace_cptr);
    admin::configure(state, root, tcb_cptr, &mut configure_frame).expect("launcher configure must succeed");

    LoadedProgram { tcb: tcb_id, vspace_cptr }
}

/// The actual "N programs, data-driven" entry point: loads every spec in
/// `specs`, in order, via [`load`], returning each resulting [`LoadedProgram`]
/// in the same order. `N` is fixed at compile time (this crate has no
/// allocator) — callers destructure the result with a matching-length array
/// pattern, e.g.
/// `let [server, client] = load_all(state, root, untyped_cptr, &specs, &mut next_slot);`.
pub fn load_all<const N: usize>(
    state: &mut KernelState,
    root: TcbId,
    untyped_cptr: CPtr,
    specs: &[ProgramSpec; N],
    next_slot: &mut CPtr,
) -> [LoadedProgram; N] {
    let mut out = [LoadedProgram { tcb: TcbId(0), vspace_cptr: 0 }; N];
    for (slot, spec) in out.iter_mut().zip(specs.iter()) {
        *slot = load(state, root, untyped_cptr, spec, next_slot);
    }
    out
}

/// ADR-0022 Part 2: retypes one 4 KiB `Frame` and maps it read/write into
/// both `(vspace_a, vaddr_a)` and `(vspace_b, vaddr_b)` — the RFC-0019 shared
/// `(runtime, service)` channel. Neither loaded program receives a capability
/// to the Frame itself (see the module doc); each just gets a live mapping at
/// its own chosen virtual address, exactly like its stack. Panics on failure,
/// same trust tier as [`load`] — this runs before either program's first
/// instruction, with root's full privilege.
/// `#[allow(dead_code)]`: this module is compiled fresh into each binary
/// that shares it via `#[path]` (see [`mint`]'s identical note) — only
/// `frame_demo/loader.rs` calls this today.
#[allow(dead_code)]
#[allow(clippy::too_many_arguments)]
pub fn map_shared_frame(
    state: &mut KernelState,
    root: TcbId,
    untyped_cptr: CPtr,
    vspace_a: CPtr,
    vaddr_a: usize,
    vspace_b: CPtr,
    vaddr_b: usize,
    next_slot: &mut CPtr,
) {
    let frame_cptr = *next_slot;
    *next_slot += 1;
    let Capability::Frame { .. } = retype_frame(state, root, untyped_cptr, ObjectType::FrameSmall, frame_cptr) else {
        panic!("expected a Frame capability");
    };
    map(state, root, frame_cptr, vspace_a, vaddr_a, PERM_R | PERM_W | PERM_U);
    map(state, root, frame_cptr, vspace_b, vaddr_b, PERM_R | PERM_W | PERM_U);
}

/// Copies `package` (a signed `.lpkg`, at most one megapage) into a fresh
/// `FrameMega` and maps it **read-only** at [`PACKAGE_VADDR`] in each of
/// `vspaces`: the launch binder and the runtime verify the same immutable bytes
/// ([RFC-0020](../../lantern-rfcs/rfcs/0020-launch-binder.md)). Neither program
/// gets a capability to the Frame, and root drops its own, so nothing can remap
/// or write it. The launcher is not trusted for the bytes' integrity: each
/// program verifies the signature itself. Pass the length in `arg0`; the rest of
/// the megapage is zero.
#[allow(dead_code)]
pub fn map_package(
    state: &mut KernelState,
    root: TcbId,
    untyped_cptr: CPtr,
    package: &[u8],
    vspaces: &[CPtr],
    next_slot: &mut CPtr,
) {
    assert!(package.len() <= lantern_hal::RISCV64_MEGAPAGE_SIZE, "a package must fit one megapage");
    let frame_cptr = *next_slot;
    let Capability::Frame { id: frame_id, .. } = retype_frame(state, root, untyped_cptr, ObjectType::FrameMega, frame_cptr) else {
        panic!("expected a Frame capability");
    };
    let paddr = state.frames.get(frame_id.0 as usize).unwrap().paddr;
    // SAFETY: as `load`'s segment copy — a Frame just retyped, zeroed,
    // exclusively the launcher's, identity-mapped here; `package` fits it
    // (asserted).
    unsafe { core::ptr::copy_nonoverlapping(package.as_ptr(), paddr as *mut u8, package.len()) };
    for &vspace in vspaces {
        map(state, root, frame_cptr, vspace, PACKAGE_VADDR, PERM_R | PERM_U);
    }
    delete(state, root, frame_cptr);
}

/// [RFC-0031](../../lantern-rfcs/rfcs/0031-storage-a-block-driver-and-the-store-on-disk.md): the first virtio-mmio slot the
/// device tree lists, lowest address first, holding a modern (version 2) block device: its register page's physical
/// address and its interrupt line. Boot reads only each slot's magic, version and device ID; the driver does everything
/// else.
#[allow(dead_code)]
pub fn find_virtio_blk() -> Option<(usize, u16)> {
    find_virtio(2)
}

/// As [`find_virtio_blk`], for any virtio device ID: 1 for a network card, 4 for a random-number generator
/// ([RFC-0035](../../lantern-rfcs/rfcs/0035-pairwise-network-identities.md)).
#[allow(dead_code)]
pub fn find_virtio(device_id: u32) -> Option<(usize, u16)> {
    crate::platform::get().virtio().iter().find_map(|slot| {
        let base = slot.base as usize;
        let line = u16::try_from(slot.irq).ok()?;
        // SAFETY: a `virtio,mmio` node's registers from the device tree, read in boot's identity-mapped S-mode before any
        // program runs. Reading these registers has no side effect.
        let read = |offset: usize| unsafe { core::ptr::read_volatile((base + offset) as *const u32) };
        (read(0) == 0x7472_6976 && read(4) == 2 && read(8) == device_id).then_some((base, line))
    })
}

/// An NVMe controller [`find_nvme`] found. It can't read or write memory until [`Nvme::start_dma`].
#[derive(Clone, Copy)]
#[allow(dead_code)]
pub struct Nvme {
    /// Its registers' physical address and size.
    pub paddr: usize,
    pub size: usize,
    /// Its INTx line, if the host routes one to the interrupt controller.
    pub line: Option<u16>,
    /// The ID the machine's IOMMU knows it by, if it's behind one (RFC-0040).
    pub device_id: Option<u32>,
    /// Its PCI command register, in configuration space, and its root port's, where boot turned that off too.
    command: usize,
    root_command: Option<usize>,
}

const PCI_COMMAND: usize = 0x04;
const PCI_COMMAND_MEMORY: u32 = 1 << 1;
const PCI_COMMAND_BUS_MASTER: u32 = 1 << 2;

impl Nvme {
    /// Lets the controller read and write memory: called once its IOMMU window, if it has one, is in force.
    #[allow(dead_code)]
    pub fn start_dma(&self) {
        for command in [Some(self.command), self.root_command].into_iter().flatten() {
            let command = command as *mut u32;
            // SAFETY: the function's and its root port's own command registers, which `find_nvme` left reachable, in boot's
            // S-mode before any program runs. The status half is written with zeros, which clears nothing.
            unsafe { core::ptr::write_volatile(command, core::ptr::read_volatile(command) & 0xffff | PCI_COMMAND_BUS_MASTER) };
        }
    }
}

/// [RFC-0039](../../lantern-rfcs/rfcs/0039-bring-up-on-the-k3-pico-itx.md) §4: the first NVMe controller on a PCIe
/// host's first bus, hosts in the tree's order, its registers ready: BAR0, its 64-bit memory BAR, at an address in the
/// host's memory window (the firmware's, if it assigned one, otherwise the window's start), memory decoding on, and bus
/// mastering off, so nothing the firmware left it doing reaches memory ([`Nvme::start_dma`]).
///
/// Boot writes only this function's BAR0 and command register, and on a DesignWare host (the K3's) the root port's bus
/// numbers, command register and memory window, and two address-translation regions; the driver does everything else.
#[allow(dead_code)]
pub fn find_nvme() -> Option<Nvme> {
    stop_pci_dma();
    crate::platform::get().pci().find_map(|pci| match pci.config {
        crate::platform::PciConfig::Ecam(ecam) => ecam_nvme(pci, ecam),
        crate::platform::PciConfig::DesignWare { dbi, atu, config, link, control } => {
            // SAFETY: the port's clock and reset register, from the device tree, identity-reachable in boot's S-mode.
            if !unsafe { crate::designware::port_on(control as usize) } {
                crate::println!("boot: PCIe host {:#x}: off (the firmware didn't bring it up), no disk there", dbi.base);
                return None;
            }
            designware_nvme(pci, dbi.base as usize, atu.base as usize, config, link.base as usize)
        }
    })
}

/// RFC-0040 §3: turns bus mastering off in every PCI function on each host's first bus, or, on a DesignWare host whose link
/// is up, in its root port. Either stops everything below too.
fn stop_pci_dma() {
    for pci in crate::platform::get().pci() {
        match pci.config {
            crate::platform::PciConfig::Ecam(ecam) => {
                for slot in 0..256usize {
                    let config = ecam.base as usize + ((pci.bus_first as usize) << 20 | slot << 12);
                    if config + 0x1000 > (ecam.base + ecam.size) as usize {
                        break;
                    }
                    let command = (config + PCI_COMMAND) as *mut u32;
                    // SAFETY: the host's ECAM space from the device tree, identity-reachable in boot's S-mode; an absent
                    // function reads as all ones, and is left alone.
                    unsafe {
                        if core::ptr::read_volatile(config as *const u32) & 0xffff != 0xffff {
                            let now = core::ptr::read_volatile(command) & 0xffff;
                            core::ptr::write_volatile(command, now & !PCI_COMMAND_BUS_MASTER);
                        }
                    }
                }
            }
            // SAFETY: the host's `control` register, and `link` and `dbi` blocks, from the device tree, as
            // `designware_nvme`'s; the blocks are touched only if the port is on.
            crate::platform::PciConfig::DesignWare { dbi, link, control, .. } => unsafe {
                if crate::designware::port_on(control as usize) && crate::designware::link_up(link.base as usize) {
                    crate::designware::stop_dma(dbi.base as usize);
                }
            },
        }
    }
}

const CLASS_NVME: u32 = 0x01_08_02;

/// A function's ID, class code and header-type register, from its configuration registers at `config`.
///
/// # Safety
/// `config` must be a present function's configuration space, reachable in boot's S-mode before any program runs.
/// Reading these registers has no side effect.
unsafe fn identify(config: usize) -> (u32, u32, u32) {
    let reg = |offset: usize| (config + offset) as *const u32;
    // SAFETY: forwarded from this function's own contract.
    unsafe { (core::ptr::read_volatile(reg(0)), core::ptr::read_volatile(reg(8)) >> 8, core::ptr::read_volatile(reg(0xc))) }
}

/// QEMU `virt`'s ECAM host: every device and function on its first bus.
fn ecam_nvme(pci: &crate::platform::PciHost, ecam: crate::platform::Region) -> Option<Nvme> {
    for device in 0..32u32 {
        for function in 0..8u32 {
            let config = ecam.base as usize + ((pci.bus_first << 20 | device << 15 | function << 12) as usize);
            if config + 0x1000 > (ecam.base + ecam.size) as usize {
                return None;
            }
            // SAFETY: the host's ECAM space from the device tree, identity-reachable in boot's S-mode; an absent
            // function reads as all ones.
            let (id, class, header) = unsafe { identify(config) };
            if id & 0xffff == 0xffff {
                if function == 0 {
                    break;
                }
                continue;
            }
            if class == CLASS_NVME {
                let reg = |offset: usize| (config + offset) as *mut u32;
                return nvme_bar(pci, reg, pci.bus_first, device, function).map(|(nvme, _)| nvme);
            }
            // Not multi-function: no functions past 0.
            if function == 0 && header & (1 << 23) == 0 {
                break;
            }
        }
    }
    None
}

/// A DesignWare host, the K3's, whose link the firmware brought up: the one device below its root port. Configuration
/// requests go out through translation region 1, pointed at each function in turn; the NVMe controller's registers,
/// once its BAR is placed, through region 0. See [`crate::designware`].
fn designware_nvme(
    pci: &crate::platform::PciHost,
    dbi: usize,
    atu: usize,
    config: crate::platform::Region,
    link: usize,
) -> Option<Nvme> {
    use crate::designware::{self, REGION_CFG, REGION_MEM, TYPE_CFG0, TYPE_MEM};
    // SAFETY: the host's `link`, `dbi` and `atu` blocks and its configuration window, from the device tree,
    // identity-reachable in boot's S-mode before any program runs. Functions are read only once the link is up, and only
    // those the header type says are there.
    unsafe {
        // Firmware brings a link up only if it used the host itself: U-Boot does on `nvme scan` or `pci enum`.
        if !designware::link_up(link) {
            crate::println!("boot: PCIe host {dbi:#x}: link down (the firmware didn't bring it up), no disk there");
            return None;
        }
        designware::root_port(dbi, pci.bus_first);
        let bus = pci.bus_first + 1;
        let window = config.base as usize;
        for function in 0..8u32 {
            if !designware::outbound(atu, REGION_CFG, TYPE_CFG0, config.base, designware::cfg_target(bus, function), 0x1000)
            {
                return None;
            }
            let (id, class, header) = identify(window);
            if id & 0xffff == 0xffff {
                if function == 0 {
                    crate::println!("boot: PCIe host {dbi:#x}: link up, but no device below it");
                    return None;
                }
                continue;
            }
            if class == CLASS_NVME {
                let reg = |offset: usize| (window + offset) as *mut u32;
                let (nvme, bus_address) = nvme_bar(pci, reg, bus, 0, function)?;
                let size = nvme.size as u64;
                let mapped = designware::memory_window(dbi, bus_address, size)
                    && designware::outbound(atu, REGION_MEM, TYPE_MEM, nvme.paddr as u64, bus_address, size);
                if !mapped {
                    crate::println!("boot: PCIe host {dbi:#x}: NVMe registers at bus {bus_address:#x} can't be mapped");
                }
                return mapped.then_some(Nvme { root_command: Some(dbi + designware::COMMAND), ..nvme });
            }
            if function == 0 && header & (1 << 23) == 0 {
                return None;
            }
        }
        None
    }
}

/// Sizes and, if need be, assigns `reg`'s function's BAR0, then turns on memory decoding and leaves bus mastering off.
/// The controller, and its registers' bus address.
fn nvme_bar(
    pci: &crate::platform::PciHost,
    reg: impl Fn(usize) -> *mut u32,
    bus_number: u32,
    device: u32,
    function: u32,
) -> Option<(Nvme, u64)> {
    const BAR0: usize = 0x10;
    // SAFETY: this function's own configuration registers, as its finder's; decoding is off while BAR0 is sized.
    unsafe {
        let command = core::ptr::read_volatile(reg(PCI_COMMAND)) & 0xffff & !(PCI_COMMAND_MEMORY | PCI_COMMAND_BUS_MASTER);
        core::ptr::write_volatile(reg(PCI_COMMAND), command);
        let (lo, hi) = (core::ptr::read_volatile(reg(BAR0)), core::ptr::read_volatile(reg(BAR0 + 4)));
        // A 64-bit memory BAR, as NVMe's is: bit 0 clear (memory), bits 2:1 = 2 (64-bit).
        if lo & 1 != 0 || (lo >> 1) & 3 != 2 {
            return None;
        }
        core::ptr::write_volatile(reg(BAR0), u32::MAX);
        core::ptr::write_volatile(reg(BAR0 + 4), u32::MAX);
        let mask = (core::ptr::read_volatile(reg(BAR0 + 4)) as u64) << 32 | (core::ptr::read_volatile(reg(BAR0)) & !0xf) as u64;
        let size = (!mask).wrapping_add(1);
        let firmware = (hi as u64) << 32 | (lo & !0xf) as u64;
        // The firmware's assignment, in whichever window holds it; otherwise the 32-bit window's start.
        let inside =
            |w: &crate::platform::Window, bus: u64| bus >= w.pci && bus.checked_add(size).is_some_and(|e| e <= w.pci + w.size);
        let chosen = if firmware != 0 {
            [pci.mem32, pci.mem64].into_iter().flatten().find(|w| inside(w, firmware)).map(|w| (w, firmware))
        } else {
            pci.mem32.and_then(|w| Some((w, w.pci.checked_add(size - 1)? & !(size - 1))))
        };
        let valid = size >= 0x2000 && size.is_power_of_two();
        let Some((window, bus)) = chosen.filter(|(w, bus)| valid && inside(w, *bus)) else {
            core::ptr::write_volatile(reg(BAR0), lo);
            core::ptr::write_volatile(reg(BAR0 + 4), hi);
            return None;
        };
        core::ptr::write_volatile(reg(BAR0), bus as u32 | (lo & 0xf));
        core::ptr::write_volatile(reg(BAR0 + 4), (bus >> 32) as u32);
        core::ptr::write_volatile(reg(PCI_COMMAND), command | PCI_COMMAND_MEMORY);
        let pin = (core::ptr::read_volatile(reg(0x3c)) >> 8) & 0xff;
        let line = (pin != 0).then(|| pci.intx_line(bus_number, device, function, pin)).flatten();
        let cpu = window.cpu + (bus - window.pci);
        let nvme = Nvme {
            paddr: cpu as usize,
            size: size as usize,
            line: line.and_then(|l| u16::try_from(l).ok()),
            device_id: pci.iommu_device_id(bus_number, device, function),
            command: reg(PCI_COMMAND) as usize,
            root_command: None,
        };
        Some((nvme, bus))
    }
}

/// Carves `bytes` from `untyped_cptr` into a new `Untyped` at `dest` that boot marks for DMA: a Frame retyped from it
/// reveals its physical address (RFC-0031). Give it to a driver, and to nothing else. Its own physical address, for the
/// device's IOMMU window (RFC-0040).
#[allow(dead_code)]
pub fn dma_untyped(state: &mut KernelState, root: TcbId, untyped_cptr: CPtr, dest: CPtr, bytes: usize) -> usize {
    retype_untyped(state, root, untyped_cptr, dest, bytes);
    let cnode = state.tcbs.get(root.0 as usize).unwrap().cspace.expect("root has a CSpace");
    let Some(Capability::Untyped { id, .. }) = state.cnodes.get(cnode.0 as usize).unwrap().get(dest) else {
        panic!("expected an Untyped capability");
    };
    let untyped = state.untypeds.get_mut(id.0 as usize).unwrap();
    untyped.dma = true;
    // Its first free byte, asked of a copy: nothing is taken from the Untyped itself.
    let mut copy = *untyped;
    copy.bump(1, 1).expect("an Untyped just carved from memory is empty")
}

/// One page holding `bytes`, mapped with `perms` at `vaddr` in `vspace`. Nobody gets a capability to it, and root drops its
/// own, so it's that program's alone.
#[allow(dead_code)]
#[allow(clippy::too_many_arguments)]
pub fn map_page(state: &mut KernelState, root: TcbId, untyped_cptr: CPtr, bytes: &[u8], vspace: CPtr, vaddr: usize, perms: usize, next_slot: &mut CPtr) {
    assert!(bytes.len() <= lantern_hal::RISCV64_PAGE_SIZE);
    let frame_cptr = *next_slot;
    let Capability::Frame { id, .. } = retype_frame(state, root, untyped_cptr, ObjectType::FrameSmall, frame_cptr) else {
        panic!("expected a Frame capability");
    };
    let paddr = state.frames.get(id.0 as usize).unwrap().paddr;
    // SAFETY: a page just retyped and zeroed, the launcher's alone, reached physically here; the bytes fit it (asserted).
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), paddr as *mut u8, bytes.len()) };
    map(state, root, frame_cptr, vspace, vaddr, perms);
    delete(state, root, frame_cptr);
}

/// [RFC-0029](../../lantern-rfcs/rfcs/0029-a-confined-launcher.md)'s package-set format: each of `entries` in its own
/// fresh `FrameMega`, its length (8 bytes, little-endian) then its bytes, mapped **read-only** at `vaddr + i × 2 MiB` in
/// each of `vspaces`, at most two (a Frame's mapping limit). Nobody gets a capability to the Frames, and root drops its
/// own, so nothing can remap or write them. Each program that reads one verifies it itself.
#[allow(dead_code)]
pub fn map_set(
    state: &mut KernelState,
    root: TcbId,
    untyped_cptr: CPtr,
    entries: &[&[u8]],
    vspaces: &[CPtr],
    vaddr: usize,
    next_slot: &mut CPtr,
) {
    const HEADER: usize = 8;
    let mega = lantern_hal::RISCV64_MEGAPAGE_SIZE;
    for (i, entry) in entries.iter().enumerate() {
        assert!(entry.len() + HEADER <= mega, "a set entry must fit one megapage with its length");
        let frame_cptr = *next_slot;
        let Capability::Frame { id, .. } = retype_frame(state, root, untyped_cptr, ObjectType::FrameMega, frame_cptr) else {
            panic!("expected a Frame capability");
        };
        let paddr = state.frames.get(id.0 as usize).unwrap().paddr;
        // SAFETY: as `map_package`'s: a Frame just retyped and zeroed, the launcher's alone, reached physically here;
        // the length and bytes fit it (asserted).
        unsafe {
            core::ptr::copy_nonoverlapping((entry.len() as u64).to_le_bytes().as_ptr(), paddr as *mut u8, HEADER);
            core::ptr::copy_nonoverlapping(entry.as_ptr(), (paddr + HEADER) as *mut u8, entry.len());
        }
        for &vspace in vspaces {
            map(state, root, frame_cptr, vspace, vaddr + i * mega, PERM_R | PERM_U);
        }
        delete(state, root, frame_cptr);
    }
}

/// Maps one megapage of device memory at `paddr` read/write into `vspace` (RFC-0022). Nothing here is
/// a general device capability: the launcher, already trusted with every physical range, names this
/// one. Its `Untyped` is a device one, so the kernel never zeroes it on retype
/// ([RFC-0030](../../lantern-rfcs/rfcs/0030-process-lifecycle-faults-and-reclamation.md)). `paddr`
/// must be megapage-aligned.
#[allow(dead_code)]
pub fn map_device_frame(state: &mut KernelState, root: TcbId, paddr: usize, vspace: CPtr, vaddr: usize, next_slot: &mut CPtr) {
    let id = state
        .untypeds
        .alloc(Untyped::device(1, paddr, lantern_hal::RISCV64_MEGAPAGE_SIZE))
        .expect("untyped pool exhausted");
    let untyped_cptr = *next_slot;
    *next_slot += 1;
    let cnode = state.tcbs.get(root.0 as usize).unwrap().cspace.expect("root has a CSpace");
    *state.cnodes.get_mut(cnode.0 as usize).unwrap().slot_mut(untyped_cptr).unwrap() =
        Capability::Untyped { id: UntypedId(id as u16), rights: Rights::ALL };

    let frame_cptr = *next_slot;
    *next_slot += 1;
    let frame = retype(state, root, untyped_cptr, ObjectType::FrameMega, frame_cptr);
    assert!(matches!(frame, Capability::Frame { .. }), "expected a Frame capability");
    map(state, root, frame_cptr, vspace, vaddr, PERM_R | PERM_W | PERM_U);
    delete(state, root, frame_cptr);
    delete(state, root, untyped_cptr);
}

/// [`map_device_frame`], for one 4 KiB device page: a driver gets exactly its own registers. The UART's megapage also
/// holds the virtio devices, so mapping it whole would hand those over too
/// ([RFC-0027](../../lantern-rfcs/rfcs/0027-interrupt-delivery-timer-and-idle.md)). Never cleared, as a device Frame
/// mustn't be written to by anyone but its driver.
#[allow(dead_code)]
pub fn map_small_device_frame(state: &mut KernelState, root: TcbId, paddr: usize, vspace: CPtr, vaddr: usize, next_slot: &mut CPtr) {
    let id = state
        .untypeds
        .alloc(Untyped::device(1, paddr, lantern_hal::RISCV64_PAGE_SIZE))
        .expect("untyped pool exhausted");
    let untyped_cptr = *next_slot;
    *next_slot += 1;
    let cnode = state.tcbs.get(root.0 as usize).unwrap().cspace.expect("root has a CSpace");
    *state.cnodes.get_mut(cnode.0 as usize).unwrap().slot_mut(untyped_cptr).unwrap() =
        Capability::Untyped { id: UntypedId(id as u16), rights: Rights::ALL };

    let frame_cptr = *next_slot;
    *next_slot += 1;
    let frame = retype(state, root, untyped_cptr, ObjectType::FrameSmall, frame_cptr);
    assert!(matches!(frame, Capability::Frame { .. }), "expected a Frame capability");
    map(state, root, frame_cptr, vspace, vaddr, PERM_R | PERM_W | PERM_U);
    delete(state, root, frame_cptr);
    delete(state, root, untyped_cptr);
}

/// Puts an `IrqHandler` for `line` in the launcher's slot `dest`, to grant like any other capability. Only boot code
/// creates handlers (RFC-0027): there's no `IrqControl` capability yet.
#[allow(dead_code)]
pub fn irq_handler(state: &mut KernelState, root: TcbId, line: u16, dest: CPtr) {
    let cap = lantern_kernel::irq::create(state, line).expect("one handler per line, and room in the pool");
    let cnode = state.tcbs.get(root.0 as usize).unwrap().cspace.expect("root has a CSpace");
    *state.cnodes.get_mut(cnode.0 as usize).unwrap().slot_mut(dest).unwrap() = cap;
}

/// Puts a `Deadline` in the launcher's slot `dest`, to grant like any other capability. Only boot code creates them
/// ([RFC-0028](../../lantern-rfcs/rfcs/0028-deadlines-and-a-capability-clock.md)), and holding one is the only way to read
/// the clock.
#[allow(dead_code)]
pub fn deadline(state: &mut KernelState, root: TcbId, dest: CPtr) {
    let cap = lantern_kernel::deadline::create(state).expect("room in the deadline pool");
    let cnode = state.tcbs.get(root.0 as usize).unwrap().cspace.expect("root has a CSpace");
    *state.cnodes.get_mut(cnode.0 as usize).unwrap().slot_mut(dest).unwrap() = cap;
}


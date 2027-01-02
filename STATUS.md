# lantern-boot — Status

**Phase:** 1 (Microkernel prototype) — opened per [RFC-0004](../lantern-rfcs/rfcs/0004-phase-0-to-phase-1-transition.md), **closed** per [RFC-0009](../lantern-rfcs/rfcs/0009-phase-1-to-phase-2-transition.md)/[ADR-0014](../lantern-rfcs/adr/0014-phase-1-complete-phase-2-opened.md); `riscv64` loader boots and, via a real ELF loader (RFC-0008/ADR-0012), runs two mutually confined, independently-built programs exchanging IPC under QEMU, with IPC latency benchmarked ([ADR-0013](../lantern-rfcs/adr/0013-ipc-latency-benchmark.md)). This crate's own remaining "Next" items below (`x86-64` boot, 4 KiB pages, ...) continue as ordinary engineering work — the Roadmap's phase gate has moved on to Phase 3 (RFC-0017/ADR-0021), this crate's Phase 1 backlog hasn't.

**Roadmap:** Phase 3 closed and Phase 4 (hardware and assurance) opened, 2026-11-16, per [RFC-0036](../lantern-rfcs/rfcs/0036-phase-3-to-phase-4-transition.md)/[ADR-0041](../lantern-rfcs/adr/0041-phase-3-complete-phase-4-opened.md).

## Done
- **Timing jitter measured, and sampled better (2027-01-02, [RFC-0041](../lantern-rfcs/rfcs/0041-root-of-trust-on-the-k3.md)
  step 2).** On the K3, one start in eight failed the jitter's health test and so had no keys: a sample covered too few memory
  accesses. `lantern-boot-jitter-probe` measured six settings there (`scripts/jitter-probe.sh`). A sample now covers 128
  accesses, not 4, and the test assumes one bit a sample, not half.
- **Published programs hold no local paths (2027-01-02).** `scripts/rebuild-assets.sh` rebuilds the programs in `assets/`
  with the building machine's paths replaced, and fails if any are left. Versions before this one hold them, in the history.
- **The system shows what booted (2027-01-01, [RFC-0041](../lantern-rfcs/rfcs/0041-root-of-trust-on-the-k3.md)/[ADR-0046](../lantern-rfcs/adr/0046-root-of-trust-reversible-part.md) step 5).** The EFI loader hashes the
  boot image's file with BLAKE3 before placing it, and boot (`src/measure.rs`) hashes each program it starts, chaining
  them into one summary. Boot prints the summary; the shell's `measurements` shows the list; `lantern-mkdisk --hash` gives
  the same hashes for the files. It's a statement, not a proof: nothing signs it, and a changed image could show any list.
  Checked in QEMU by `scripts/boot-disk.sh`, and on the board by `board-run.sh`.
- **Keys belong to one machine (2027-01-01, [RFC-0041](../lantern-rfcs/rfcs/0041-root-of-trust-on-the-k3.md)/[ADR-0046](../lantern-rfcs/adr/0046-root-of-trust-reversible-part.md) step 3).** The system's keystore no longer
  uses demo constants. On its first start a machine makes a 256-bit seed, kept on the disk's new keystore partition, and
  each key is BLAKE3, keyed by the seed, of its purpose. Without a seed there are no keys. **The system now needs a
  random-number generator, and disks made before this must be made again.** Proved in QEMU by `scripts/net-matrix.sh`, and on
  the board by `board-run.sh`. The single-service demo images keep their fixed keys.
- **Randomness no longer trusts one source (2027-01-01, [RFC-0041](../lantern-rfcs/rfcs/0041-root-of-trust-on-the-k3.md)/[ADR-0046](../lantern-rfcs/adr/0046-root-of-trust-reversible-part.md) step 2).** `rng-driver/`
  is now a ChaCha20 generator keyed by BLAKE3 over the hardware's bytes, timing jitter that boot samples (`src/jitter.rs`),
  and a seed on the disk's new seed partition, replaced at each start before anything is served. SP 800-90B's two health
  tests run at start-up and on every request; a failure stops it for good. Two programs share it: `lantern-rng-driver` for
  virtio-rng, and `lantern-k3-rng` for the K3's generator, which boot starts only behind the fence. The shell's
  `randomness` shows its state. Proved in QEMU by `scripts/net-matrix.sh`; and on the board by
  `board-run.sh`, where the wallet made its root from it. The board has no network driver, so no session has run there.
  The programs the system image embeds are now stripped, which keeps it inside its 4 MiB.
- **The K3's other devices are fenced off (2027-01-01, [RFC-0041](../lantern-rfcs/rfcs/0041-root-of-trust-on-the-k3.md)/[ADR-0046](../lantern-rfcs/adr/0046-root-of-trust-reversible-part.md) step 4).** `src/iopmp.rs` programs
  eight of the K3's nine IOPMP checkers and locks them until a reset, before any program runs: devices LanternOS doesn't
  drive can't reach its memory, the disk's PCIe path reaches only its driver's window and the IOMMU's tables (read-only),
  and the real-time cores keep only their own memory. A K3 that can't be fenced is refused. Proved on the board by
  `lantern-boot-fence-demo` (a device's write over boot's image lands with the `fence-off` feature, and is refused and
  recorded without it) and by `board-run.sh`. Host tests run it against a simulated checker; QEMU has none, and the system
  image lists that as a software-only limit.
- **The disk's device is confined by the IOMMU (2026-12-20, [RFC-0040](../lantern-rfcs/rfcs/0040-iommu-confined-drivers.md)/[ADR-0045](../lantern-rfcs/adr/0045-iommu-confined-drivers.md)).** `src/iommu.rs`
  builds, once, a three-level device directory whose only valid entry is the NVMe controller's, with one 2 MiB identity
  window over its driver's DMA `Untyped`, and turns the IOMMU on before the driver starts. A machine whose IOMMU can't be
  turned on is refused. On the K3, U-Boot's boot script (`lantern_iommu`, given in RFC-0040's step 0)
  takes port A out of bypass before starting it; boot checks the bit and refuses the machine if it's set
  (`IommuError::Bypassed`). Proved by `scripts/iommu-demo.sh` in QEMU (a hostile NVMe driver whose write is refused and
  recorded, lands with the IOMMU off, and a machine whose IOMMU can't translate is refused), and on the board by the same
  images and `board-run.sh`. The `iommu-probe` feature builds the step-by-step diagnosis that found the bypass bit's timing.
- **LanternOS runs on the K3 Pico-ITX (2026-12-19, [RFC-0039](../lantern-rfcs/rfcs/0039-bring-up-on-the-k3-pico-itx.md)/[ADR-0044](../lantern-rfcs/adr/0044-bring-up-on-the-k3-pico-itx.md)).** It starts
  from the board's NVMe, and RFC-0032's proof passes there across a power cycle, run by `scripts/board-run.sh`. The system
  image states its RFC-0036 hardware tier and three software-only limits at boot, which the runner checks; `BOOT_WAIT` gives
  a person time to power-cycle.
- **Bring-up groundwork for the K3 Pico-ITX, in QEMU (2026-11-23, [RFC-0039](../lantern-rfcs/rfcs/0039-bring-up-on-the-k3-pico-itx.md), the QEMU half).** Boot reads the
  machine from the device tree (`src/fdt.rs`, `src/platform.rs`, fixtures in `testdata/`), prints through SBI until it has,
  boots on any hart, and links position-independent, relocating itself (`build.rs`, `src/entry.rs`). The EFI loader puts
  the kernel in the lowest free range, copies the device tree before `ExitBootServices`, and hands over what the firmware
  keeps. NVMe on an ECAM PCIe host (`launch::find_nvme`, new `nvme-driver/`), preferred over virtio-blk. Scripts take
  `MACHINE`, `SMP`, `CPU`, `DISK_BUS`; new `scripts/any-hart.sh` and `scripts/board-run.sh`.
- **Signed models and the archive (2026-11-19, [RFC-0038](../lantern-rfcs/rfcs/0038-signed-models-and-kept-audit-history.md)/[ADR-0043](../lantern-rfcs/adr/0043-signed-models-and-kept-audit-history.md)).** The inference service accepts only a model package a trusted
  publisher signed (`assets/model.digest` removed); `tools/mkmodel` signs, and can `--repackage`; `get-model.sh` pins
  the conversion's digest and makes `stories15M.lmod`. The system image adds the archiver, and `lantern-mkdisk` an 18
  MiB archive partition (`--no-archive` leaves it out); the volume serves it under `ARCHIVE`; the keystore grants the
  archiver a sealing key, and doesn't audit its sealing. Boot test feature `audit-ring-test`. console-matrix: 36 cases.
- Boot flow and trust chain sketched and reviewed ([ARCHITECTURE.md](./ARCHITECTURE.md)).
- Boot-integrity threat model drafted and reviewed.
- **First loader code merged and running under real QEMU** (`src/`, `riscv64` only —
  `x86-64` boot deferred, see "Next"): a linker script placing the kernel at
  `0x8020_0000` (OpenSBI's default payload address on QEMU's `virt` machine), a hand-written
  `_start` (stack setup, BSS clear, parks any hart other than the boot hart), a raw
  boot-internal ns16550a UART driver (`src/uart.rs` — **not** `lantern-hal`'s not-yet-built
  "early console" HAL item; hardcoded to QEMU `virt`'s fixed UART0 address, kept clearly
  separate), and `boot_main` installing `lantern-kernel`'s trap handler via
  `lantern_hal::Hardware::install_trap_handler`.
- **A real two-thread "hello service" demo, first with both threads compiled directly into
  `lantern-boot`, later replaced entirely by a real ELF loader** (see below) — the earlier
  revision directly populated `lantern-kernel`'s `KernelState` (an endpoint capability, two
  threads each with their own CSpace) and cold-started the first thread; superseded, not
  extended, once `src/loader.rs` landed. This is still the first real, hardware-level (QEMU)
  validation of the entire syscall/IPC pipeline — `lantern-hal` trap entry → `lantern-kernel`
  dispatch → trap exit — not just unit tests against a fabricated `TrapFrame`.
- **Each loaded program now runs under its own Sv39 page table, in real U-mode**, using
  `lantern-hal`'s `riscv64_paging` primitives (`lantern-hal/STATUS.md`). Genuinely real: real
  address-space switching (`activate_address_space` on every context switch), real U-mode
  execution (`sret` with `sstatus.SPP/SPIE` cleared), and real per-program stack isolation.
  Two real bugs found and fixed getting here, both invisible to any unit test (neither
  `lantern-hal`'s nor `lantern-kernel`'s host tests exercise a real hardware MMU) — since
  superseded by the RFC-0008 work below but recorded here since they're still true:
  - **S-mode can never fetch instructions from a U-accessible page** (RISC-V, unconditionally
    — unlike loads/stores, `sstatus.SUM` doesn't override this for fetches). Every loaded
    program's VSpace maps the shared kernel megapage S-mode-only (`loader.rs`'s
    `map_kernel_shared`); only that program's own retyped Frames are U-accessible.
  - **A QEMU environment limitation with full 3-level Sv39 walks** — see
    `lantern-hal/STATUS.md`'s entry for the full debugging record. This crate uses 2 MiB
    megapages (`FrameSize::Mega`, RFC-0008/ADR-0012) exclusively as the documented workaround.
- **A real ELF loader** (`src/loader.rs`, `src/elf.rs` — [RFC-0008](../lantern-rfcs/rfcs/0008-vspace-frame-capabilities-and-elf-loader.md)/
  [ADR-0012](../lantern-rfcs/adr/0012-vspace-frame-capabilities-and-elf-loader.md)) replaces
  the old demo entirely: `hello-service/` is a standalone riscv64 binary (its own crate, own
  linker script), embedded via `include_bytes!` (`assets/hello-service.elf` — rebuild with
  `cd hello-service && cargo build --release`, then copy
  `target/riscv64gc-unknown-none-elf/release/lantern-hello-service` over the checked-in
  copy; not built automatically, see "Next"). **Since 2026-09-01 it (and
  `broker-service`/`broker-client`) issue syscalls through [`lantern-abi`](../lantern-abi)**
  ([RFC-0018](../lantern-rfcs/rfcs/0018-confined-execution-port.md)/[ADR-0022](../lantern-rfcs/adr/0022-confined-service-model-and-call-transport.md))
  — the one non-TCB crate that owns the `ecall` asm, the message-tag packing, the
  `#[panic_handler]`, and `_start` (`lantern_abi::entry!`) — instead of each hand-rolling its
  own. Their `Cargo.toml` `path` dep on `../../lantern-abi` needs the usual
  path→`git` rewrite when pushing `lantern-boot` standalone (same as `lantern-kernel` →
  `lantern-hal`). The broker demo and the hello-service benchmark produce identical output
  under QEMU after the switch (benchmark `instret/round-trip min` unchanged within TCG
  run-to-run variance). `elf.rs` is a minimal, hand-written ELF64
  parser (`PT_LOAD` only, strict header/bounds validation, a small explicit skip-list for
  harmless-but-common segment types like `PT_GNU_STACK`, everything else rejected — no
  external ELF-parsing crate, per RFC-0008's TCB-impact reasoning). `loader.rs` retypes real
  VSpace/Frame capabilities (RFC-0008), maps each `PT_LOAD` segment and a stack Frame via
  the real `FrameInvoke::Map` syscall path, and grants each loaded program's CSpace
  *exactly* the shared endpoint capability it needs and nothing else — the actual "confined
  hello service reachable only via a granted capability" RFC-0004 names as Phase 1's exit
  criterion, loading the *same* binary twice (as server, then client, chosen by `arg0`) into
  two mutually confined programs. Confirmed under `qemu-system-riscv64 -machine virt -bios
  default`, from a clean rebuild, release profile:
  ```
  boot: entering client (loaded ELF, own VSpace, U-mode)
  boot: client Call'd with payload 21
  boot: a Recv rendezvoused; receiver now has payload 21
  boot: server Reply'd 42; caller now resumed with reply 42
  ```
  `main.rs`'s `boot_trap_handler` narrates each syscall from S-mode, since the loaded
  program itself can't `println!` (U-mode can't reach S-mode-only `fmt`/UART code any more
  than S-mode can fetch from a U-accessible page).
- **`src/main.rs`'s `#![no_std]`/`#![no_main]` are now conditional on `not(test)`**, and
  every `riscv64`-only module is `#[cfg(target_arch = "riscv64")]`-gated (matching
  `lantern-hal`/`lantern-kernel`'s existing pattern) — this crate's own build still defaults
  to `riscv64gc-unknown-none-elf` (`.cargo/config.toml`), but `elf.rs` (portable, no
  hardware dependency) now has real host-test coverage via
  `cargo test --target <host triple>`.
- Extended `lantern_hal::Hal` with `initial_trap_frame`/`enter_thread` — primitives for
  starting a thread that has never trapped before, which didn't previously exist (only
  save/restore *around* a trap did). Implemented for `riscv64`, verified by disassembly and
  now by the real QEMU run above; stubbed (`unimplemented!()`) for `x86-64`, consistent with
  deferring `x86-64` boot.
- **Found and fixed a real bug in `lantern-hal`'s `riscv64` trap trampoline** while getting
  this demo running: it only ever wrote back `mr0..mr3`/the tag to real registers, and
  advanced `sepc` *after* the handler ran — both silently discarded every context switch
  `lantern-kernel` performs (which replaces the *entire* saved register state, `sepc`
  included). No unit test could have caught this, since none of `lantern-hal`'s or
  `lantern-kernel`'s tests exercise the actual trap-entry assembly. See
  `lantern-hal/STATUS.md`.
- `wfi` crashes under this QEMU/OpenSBI setup (logged as "Invalid opcode for CSR
  read/write instruction" shortly after) — not fully root-caused (plausibly
  `sstatus.SIE` ending up enabled after the first `sret`, then a timer interrupt firing
  into a trap handler with no interrupt/timer support to do anything about it, but that's
  a hypothesis). Moot either way, since Phase 1 has no interrupt/timer handling yet — all
  idle loops in this crate use a busy-loop (`core::hint::spin_loop()`) instead, documented
  at each site.
- **IPC latency benchmarked, closing RFC-0004's remaining exit-criterion item**
  ([ADR-0013](../lantern-rfcs/adr/0013-ipc-latency-benchmark.md)). `hello-service`
  (`hello-service/src/main.rs`) now repeats its Call/Recv+Reply round trip
  `BENCH_ROUND_TRIPS` (2000) + 1 (untimed warm-up) + `BENCH_SAFETY_MARGIN` (8, see
  "IPC round-trip loss" below) times; `main.rs`'s `boot_trap_handler` reads the riscv64
  `cycle`/`instret` counters (`rdcycle`/`rdinstret`, S-mode, no `lantern-hal` primitive
  needed) around each timed round trip and reports min/avg/max. Confirmed under real QEMU,
  release profile:
  ```
  boot: IPC benchmark done (2000 timed Call+Reply round trips, direct-switch fast path):
  boot:   cycles/round-trip  min=26477 avg=27035 max=129804
  boot:   instret/round-trip min=26507 avg=27074 max=129923
  ```
  (Run-to-run variance under QEMU/TCG is real and expected — a repeat run measured
  min=26872 avg=32081 max=179226 — see ADR-0013's fixed target for how that's handled.)
  `cycles` and `instret` tracking almost exactly 1:1 confirms this environment's QEMU/TCG
  `cycle` counter is an instruction-count proxy, not real-hardware cycle timing — see
  ADR-0013 for the full scope/methodology discussion and the Phase 1 target this sets.
- ~~**IPC round-trip loss — a real, reproducible, unresolved bug found while building the
  above benchmark.**~~ **ROOT-CAUSED AND FIXED, 2026-09-13** — see
  `lantern-kernel/STATUS.md`'s "Known Phase 1 gaps" for the full writeup. In short:
  `admin::configure` auto-`make_ready`s every `TCBConfigure`d thread, and
  `enter_first_thread` never removed its own target from that ready queue before jumping
  to it — so the very first program this crate's loader runs directly was always *also*
  sitting in the ready queue. The first time it later blocked, it could pop that stale
  entry (itself) right back off, restore the context it had just saved, and return having
  switched to nothing — exactly the "occasionally drops a message with no error, no panic,
  `scheduler.current` unchanged" symptom this bullet originally described, and exactly the
  hazard `KernelState::switch_to`'s own doc comment already warned against. This also
  explains the "second, distinct-looking manifestation" below (same root cause — a
  never-cleared ready-queue entry, this time in a *different* schedule position, not a
  different bug) and the 2026-09-13 100%-reproducible one `lantern-boot-keystore-demo`
  found the same day (below). Fixed in `lantern-kernel` (`enter_first_thread` now clears
  its target from the ready queue first); `BENCH_SAFETY_MARGIN`'s tolerance is no longer
  needed for correctness but is left in place as harmless slack, not removed this round.
  `hello-service`, `broker-demo`, `frame-demo`, and `keystore-demo` all QEMU-regression-
  checked clean after the fix.
- **`loader.rs`'s direct pool write is gone** — it now places each loaded program's shared
  endpoint capability via `lantern-kernel`'s new `CNodeInvoke::CopyCross`
  ([RFC-0010](../lantern-rfcs/rfcs/0010-cross-process-capability-transfer-and-brokering.md),
  see `lantern-kernel/STATUS.md`), a real, capability-checked cross-CNode invocation instead
  of a raw slot poke. Required giving root its own founding self-CNode capability
  ([`SELF_CNODE_CPTR`]) so it can name itself as `CopyCross`'s source argument, and retyping
  + minting the shared endpoint as a real capability (`ObjectType::Endpoint` retype, then
  `CNodeInvoke::Mint` for its badge) rather than constructing a `Capability::Endpoint` value
  by hand. **This was originally attempted with RFC-0010's *other* new mechanism (live
  `extra_caps == 1` IPC transfer) and abandoned partway through**: that needs an
  already-running receiver to `Recv` with a registered destination slot, but a program's
  very first capability can't be bootstrapped that way — there's nothing to rendezvous on
  before it has *any* capability (chicken-and-egg). `CopyCross` is the administrative
  primitive that actually fits; `lantern-kernel/STATUS.md` has the full reasoning. Confirmed
  under real QEMU, clean rebuild, release profile — same two mutually confined programs,
  same full 2000-round-trip benchmark, unchanged behavior end to end:
  ```
  boot: entering client (loaded ELF, own VSpace, U-mode)
  boot: client Call'd with payload 21
  boot: a Recv rendezvoused; receiver now has payload 21
  boot: server Reply'd 42; caller now resumed with reply 42
  boot: warm-up round trip confirmed correct; benchmarking 2000 more IPC round trips...
  boot: IPC benchmark done (2000 timed Call+Reply round trips, direct-switch fast path):
  boot:   cycles/round-trip  min=26732 avg=27537 max=132939
  boot:   instret/round-trip min=26754 avg=27549 max=133076
  ```
  `cargo clippy -D warnings` clean on host and `riscv64gc-unknown-none-elf` (debug and
  release); the 8 host-side `elf.rs` tests (`cargo test --target <host triple>`) unaffected.
- **A real, confined [RFC-0010](../lantern-rfcs/rfcs/0010-cross-process-capability-transfer-and-brokering.md)
  capability-broker demo**, in a **second, fully isolated binary**
  (`lantern-boot-broker-demo`, `src/broker_demo/`) — proving
  [`lantern_capabilities::Broker`](../lantern-capabilities/src/lib.rs) for real from confined
  U-mode under QEMU, not just against a direct `KernelState`. Two standalone programs
  (`broker-service/`, `broker-client/`, same shape as `hello-service/` — since 2026-09-01
  all three issue syscalls through [`lantern-abi`](../lantern-abi), not hand-rolled
  `ecall`s): `broker-client` `Call`s `broker-service` registering its own reply-leg
  destination slot (`tag.extra_caps == 2`); `broker-service` `Recv`s, then **runs the real
  `lantern_capabilities::Broker`** (since 2026-09-05, via that crate's `Abi` backend,
  `default-features = false` so nothing from the TCB is linked): `Broker::mint` (its own
  `Rights::GRANT` policy check + a real `CNodeInvoke::Mint` + badge bookkeeping) then
  `Broker::grant_via_reply` (`Reply` with the capability attached, `tag.extra_caps == 1`);
  `broker-client` then `Signal`s the granted capability — the real proof, since only a
  genuinely transferred, `WRITE`-rights capability can succeed there.
  Confirmed under real QEMU, 3/3 reproducible runs:
  ```
  broker-demo: client Call'd the broker, registering its reply destination
  broker-demo: broker Recv'd the client's request -- ok=true
  broker-demo: broker Mint'd an attenuated, badged copy of its resource -- ok=true
  broker-demo: broker Reply'd with the capability attached (extra_caps == 1) -- ok=true
  broker-demo: client Signal'd the granted capability -- ok=true (the real proof: only a
    genuinely transferred, WRITE-rights capability can succeed here)
  ```
  **Deliberately a second, isolated binary, not a third program merged into the existing
  two-thread benchmark** (`lantern-boot`'s own `[[bin]]`) — that benchmark's trap handler
  and cycle-counting narration are keyed only on syscall number, not which program issued
  it, so an interleaved `Call`/`Reply` from this demo would have misattributed timing data
  into its global `Bench` state. The two binaries share only the genuinely portable pieces
  (`elf.rs`, `pmm.rs`, `uart.rs`, `entry.rs`) via `#[path]`, each compiled fresh into its
  own separate crate root — real Cargo multi-`[[bin]]`, not code duplicated by hand.
  `load()` in `broker_demo/loader.rs` generalises `../loader.rs`'s own (which only ever
  grants one hardcoded capability) into an arbitrary `grants: &[(CPtr, CPtr)]` list, plus a
  `self_cnode_dest` case that needed its own fix: granting a loaded program a capability to
  *its own* CNode must source from *root's* freshly-retyped `cnode_cptr` (which names that
  program's CNode), not from root's own unrelated self-reference — an actual bug caught and
  fixed via the QEMU run itself (`Mint`/`Reply` both failed until corrected). See "Known
  Phase 1 gaps" above for a new, real manifestation of the IPC round-trip-loss bug found
  while building this, and how the demo's own design routes around it. `cargo clippy -D
  warnings` clean on both binaries; existing `lantern-boot` binary's own build, clippy, host
  tests, and full QEMU benchmark run all reconfirmed unaffected.
- **A unified, data-driven launcher — the RFC-0018/ADR-0022 Part 1 loader work
  ([RFC-0018](../lantern-rfcs/rfcs/0018-confined-execution-port.md)/[ADR-0022](../lantern-rfcs/adr/0022-confined-service-model-and-call-transport.md)),
  2026-09-12.** New `src/launch.rs`, shared via `#[path]` into both binaries (same
  convention as `elf.rs`/`fdt.rs`/`pmm.rs`/`uart.rs`): `ProgramSpec` (an ELF image,
  `arg0`, a `grants: &[(CPtr, CPtr)]` list `CopyCross`'d into the new program's CSpace,
  an optional self-CNode grant, and an optional heap size) is the launch description;
  `load` builds one program from a spec; `load_all::<N>` loads a fixed-size array of
  them and returns their `TcbId`s — the actual "N programs, data-driven" entry point,
  generic over `N` rather than hardcoded to two (this crate has no allocator, so `N` is
  compile-time, same discipline `lantern-kernel`'s own fixed pools use). `loader.rs`
  (hello-service demo) and `broker_demo/loader.rs` (RFC-0010 demo) are now both thin
  callers that do their own demo-specific root/Untyped/CNode bootstrap and endpoint/
  resource minting, then build a 2-entry `[ProgramSpec; 2]` and call `launch::load_all`
  — the actual "take an ELF, build it a VSpace/CNode/Tcb, wire in its capabilities" logic
  that used to be hand-duplicated across both files lives in exactly one place now.
  **Also lifts the one-Frame-per-segment `assert_eq!` both predecessor loaders carried**:
  `load` now loops, retyping and mapping one `FrameMega` per 2 MiB step across a
  segment's range and copying only the file bytes that land in each step, so a segment
  spanning more than one megapage loads correctly instead of panicking (never hit in
  practice — both demo ELFs are still small — but a real fragility removed, and required
  either way once a confined service's binary or data segment grows past 2 MiB).
  **Gained a per-program heap** (`ProgramSpec::heap_megapages`, mapped at a new
  `HEAP_VADDR` above the stack) — ordinary private memory, generalizing "give a loaded
  program scratch memory" beyond just a stack, since every future confined service wants
  one; not yet used by either demo (`heap_megapages: 0`), added because the launcher
  needed to support it before a service that actually allocates exists.
  At the time, deliberately left shared-`Frame` mapping out of scope, since
  `lantern-kernel`'s `Frame` object was capped at exactly one mapping — see the next
  entry, done the following round.
  Verified: clean `--target riscv64gc-unknown-none-elf` release build + `cargo clippy
  --all-targets -D warnings`, both binaries; 14 host tests (`cargo test --target
  x86_64-unknown-linux-gnu`, both binaries, unaffected — `elf.rs`/`fdt.rs` untouched);
  real QEMU re-run of both binaries — hello-service benchmark output unchanged (including
  at `-m 64M`), broker demo 3/3 reproducible `ok=true` runs — byte-for-byte identical to
  the pre-refactor output recorded above.
- **`launch::map_shared_frame` + a third demo proving it under real QEMU** (2026-09-13,
  [ADR-0022](../lantern-rfcs/adr/0022-confined-service-model-and-call-transport.md) Part 2 —
  see its "Implementation note"). `lantern-kernel`'s `Frame` object now allows up to two
  simultaneous mappings (`lantern-kernel/STATUS.md`); `map_shared_frame` retypes one 4 KiB
  `Frame` and invokes `Map` on it twice — once per target VSpace — while root still holds
  full boot-time privilege, before either program's first instruction runs. Neither loaded
  program needs a capability to the Frame itself, only the already-mapped virtual address
  (same as its stack). `load`/`load_all` now return a `LoadedProgram { tcb, vspace_cptr }`
  instead of a bare `TcbId`, so a caller has the `vspace_cptr` to pass here.
  **Also fixed a real, newly-surfaced bug in `load`'s segment loop**: two `PT_LOAD`
  segments landing in the same megapage (common once a binary has real `.rodata`/`.data`
  content, not just `.text` — this crate's first three demo ELFs never triggered it) tried
  to map the same virtual address twice, and the second attempt failed
  (`FrameInvoke::Map`'s "already mapped here" check, working exactly as designed). Fixed by
  restructuring `load` into three passes: compute the *set* of unique megapages across all
  segments with each one's unioned permission bits, retype+map exactly one `FrameMega` per
  unique megapage, then copy every segment's file bytes into whichever megapage(s) it
  overlaps. Caught by the new demo below — its ELFs are the first built by this crate
  large enough to have a genuine separate `.rodata` segment.
  **New third demo, `lantern-boot-frame-demo`** (`frame-service`/`frame-client`, own
  isolated boot image — same separateness reasoning as the broker demo): the first real,
  confined, QEMU-level proof that `lantern_abi::frame::Channel`
  ([RFC-0019](../lantern-rfcs/rfcs/0019-confined-service-call-protocol.md)/[ADR-0024](../lantern-rfcs/adr/0024-confined-service-call-protocol.md))
  moves bytes through an actual shared page, not just a host-side unit test. The client
  `Channel::call`s an 11-byte request; the service `Channel::recv_request`/`reply`s a real
  bitwise-NOT transform over it; the client independently recomputes the expected result
  and signals one of two distinguishable notifications depending on whether it matched —
  always an observable, differentiated outcome, never a silent hang on failure. 3/3
  reproducible `client Signal'd SUCCESS` runs. Verified: clean riscv64 release build +
  clippy on all three binaries (plus `frame-service`/`frame-client` standalone); 14 host
  tests × 3 binaries; existing hello-service benchmark and broker demo QEMU runs
  reconfirmed unaffected.
- **A fourth demo, `lantern-boot-keystore-demo`** (2026-09-13,
  [RFC-0018](../lantern-rfcs/rfcs/0018-confined-execution-port.md)/[ADR-0022](../lantern-rfcs/adr/0022-confined-service-model-and-call-transport.md)) —
  a real, confined `lantern_crypto::Keystore`, the first non-`Broker` service ported this
  way. New `keystore-service`/`keystore-client` standalone crates + `src/keystore_demo/`.
  **Phase 1 proven under QEMU, 4/4 reproducible**: the client `Call`s (registering a
  reply-leg destination, `broker-client`'s convention), `keystore-service` `Recv`s, then
  runs a **live** `Keystore::request_key_access` + `deliver_grant_via_reply` (real
  `Broker::mint`/`Reply` via the `Abi` backend, scoped to a real AEAD key it just generated)
  — `Mint'd ... ok=true`, `Reply'd ... ok=true` every run. **Phase 2 (the client using its
  granted badge to `Channel::call` SIGN/ENCRYPT/DECRYPT,
  [RFC-0019](../lantern-rfcs/rfcs/0019-confined-service-call-protocol.md)) initially did
  not complete — a `lantern-kernel` bug, not this crate's code, ROOT-CAUSED AND FIXED the
  same day (2026-09-13). See the "IPC round-trip loss" entry above and
  `lantern-kernel/STATUS.md`'s "Known Phase 1 gaps" for the full writeup: this demo's
  specific call shape (a client's first post-grant `Call`, right after a
  capability-transferring `Reply`) landed on the bug's self-pop condition 100% of the
  time, unlike `hello-service`'s ~1-in-2000. Fixed, and now 4/4 reproducible
  `client Signal'd SUCCESS`** — both ENCRYPT and DECRYPT round-trip correctly through the
  confined `keystore-service` over the real shared `Frame`. Verified: `wire` dispatch is
  the same `lantern_crypto::wire::handle_request` already unit-tested
  (`lantern-crypto/STATUS.md`, 44 tests); clean riscv64 release build + clippy on all four
  binaries plus the two new standalone crates; existing hello/broker/frame demo QEMU runs
  reconfirmed unaffected by the kernel fix.
- **A fifth demo, `lantern-boot-store-demo`** (2026-09-13, same round) — a real, confined
  [`lantern_filesystem::Store`](../lantern-filesystem), and this crate's first demo with
  **three** confined programs and **two** independent shared `Frame`s at once:
  `keystore-service` (reused verbatim, unchanged — it never cared whether its "client" is
  a human-facing demo or another confined service), new `store-service`/`store-client`
  standalone crates. `store-service` registers as `keystore-service`'s own client
  (`keystore-client`'s exact dance, replayed one layer down) to obtain a
  [`lantern_filesystem::cipher::ChannelCipher`](../lantern-filesystem) reaching the AEAD
  key over real IPC, *then* runs a live `Broker::mint`+`grant_via_reply` file-access grant
  round for `store-client`, then serves RFC-0019 READ/WRITE
  (`lantern_filesystem::wire::handle_request`) over a *second*, independent `Frame` —
  `store-service` maps both shared `Frame`s into its own single VSpace at two different
  virtual addresses. Proves the real "middle service" shape ADR-0022 describes: `Store`'s
  own AEAD calls become a fresh nested `Channel::call` to `keystore-service` *while*
  `store-service` is itself still mid-`Recv`-loop-serving its own client — the kernel
  needed no special handling for this (`reply_to` is a plain per-TCB link, undisturbed by
  any other syscalls a thread issues before eventually calling `Reply`). **4/4
  reproducible `client Signal'd SUCCESS`, first try** — the same-round IPC
  round-trip-loss fix generalizes cleanly to this more complex, nested-IPC topology, not
  just the 2-program shape it was found and fixed in. All five `lantern-boot` demos
  (`lantern-boot`, `broker-demo`, `frame-demo`, `keystore-demo`, `store-demo`)
  regression-checked together; clean riscv64 release build + clippy on both new
  standalone crates and the updated binary.
- **A sixth demo, `lantern-boot-wasm-probe-demo`** (2026-09-13, same round) — this crate's
  first **single-program** demo (the probe is entirely self-contained, no IPC to anyone),
  and the first real proof that `lantern-runtime/riscv64-probe`'s Wasmtime `no_std` +
  Pulley `riscv64` link proof ([RFC-0018](../lantern-rfcs/rfcs/0018-confined-execution-port.md)
  Part 3 / [ADR-0023](../lantern-rfcs/adr/0023-wasmtime-no-std-pulley-hosting.md)) actually
  **runs** under this crate's real loader and kernel, not just `cargo test`'s host-side
  platform-shim exercise. That probe's own doc previously said it couldn't be loaded — true
  at its original size, but for a much more precise reason than "the loader isn't ready
  yet" (which shipped weeks ago): its 64 MiB `.bss` arena alone needed ~32 of
  `lantern-kernel`'s `MAX_FRAMES` (a hard 16 system-wide,
  [`lantern-kernel/src/limits.rs`](../lantern-kernel/src/limits.rs)) — categorically too
  many, not just a lot of memory. Fixed on the `riscv64-probe` side (see
  `lantern-runtime/STATUS.md`): the arena and the binary's own heap were both bisected
  down to what the trivial embedded component actually needs (256 KiB / 2 MiB), bringing
  the whole program to ~4 `FrameMega`s total — small enough this crate's existing
  `ProgramSpec`/`launch::load_all` needed **zero changes** to load it, just a new
  single-entry loader. **4/4 reproducible `probe Signal'd SUCCESS`** under real QEMU; all
  five prior demos regression-checked unaffected. **Still not the RFC-0018 integration
  demo** — no host imports, no `IpcKeystore`/`IpcFilesystem`, no real (non-trivial) guest
  component; this demo's job was narrower and now done: prove the loader can actually
  place and run a Wasmtime+Pulley binary under the real kernel at all.
- **`ArenaGrant` — the launcher can grant a confined program a bounded pool of unmapped
  `FrameMega`s + its own VSpace capability, for it to `FrameInvoke::Map`/`Unmap` itself
  (2026-09-15, RFC-0018 Part 3)** — `launch.rs`'s `ProgramSpec::arena`/`ArenaGrant`: unlike
  every other grant in this module, these `Frame`s are retyped but deliberately left
  **unmapped**, and a capability to the program's own VSpace is copied in (same
  "chicken-and-egg... CopyCross" shape `self_cnode_dest` already uses, sourced from
  `vspace_cptr` instead). Deliberately *not* an Untyped grant — this kernel has no bounded/
  sub-Untyped retype, so that would hand the program the launcher's own unbounded retype
  authority; a fixed, launcher-sized Frame pool keeps authority bounded like every other
  grant here. `lantern-runtime/riscv64-probe`'s `platform.rs` is the first consumer (see
  `lantern-runtime/STATUS.md`).
  **Wiring this up for real found a genuine, previously-unexercised kernel-visibility bug,
  root-caused and fixed the same day.** Every earlier `FrameInvoke::Map`/`Unmap` in this
  crate's demos was the launcher calling `lantern_kernel::frame::invoke` as a plain Rust
  function pre-`enter_first_thread`, while `satp` is Bare (no translation) — any physical
  address is directly addressable then. `ArenaGrant`'s self-mapping is the first real
  `ecall` into `FrameInvoke` *after* a program's own paging is active, and RISC-V traps
  don't switch page tables, so the kernel keeps running under that same active table —
  which had no mapping for the `VSpace` root table's own physical memory (bump-allocated
  from the general-memory `Untyped`, physical addresses loaded programs' own virtual layout
  also numerically overlaps, e.g. `riscv64-probe`'s own linked `BASE_ADDRESS =
  0x8400_0000`). Confirmed live under QEMU via the monitor (`info registers`, twice, 2s
  apart — identical PC/`scause=13`(load page fault)/`stval` sitting exactly at the VSpace
  root's own physical page). A first fix attempt (identity-mapping the whole general-memory
  range S-mode-only in `map_kernel_shared`) collided with that same address reuse — the ELF
  loader's own pass-2 then fails to map `riscv64-probe`'s `.text` at `0x8400_0000` because
  the identity map already occupies that virtual address — reverted rather than shipped
  broken. **The real fix landed in `lantern-kernel`**: a new
  `object::KernelPageTables` — `VSpace` roots and `FrameInvoke::Map`'s on-demand L1/L0
  branch pages now come from a small, fixed-size arena embedded directly in `KernelState`
  (kernel `.bss`), not the general-memory `Untyped` range — so they're always inside the
  one megapage `map_kernel_shared` already maps S-mode-only into every loaded VSpace,
  regardless of which program's own table is active. `map_kernel_shared` itself
  (`launch.rs`) dropped its own `untyped_cptr`/`root` parameters, sourcing its own
  branch-page spares from the same arena. Zero `lantern-hal` changes, zero relinking of any
  service crate — see `lantern-kernel/STATUS.md` for the kernel-side writeup.
  **`wasm-probe-demo`'s `ArenaGrant` now genuinely self-maps its Wasm-linear-memory arena
  via real `FrameInvoke::Map`/`Unmap`, 4/4 reproducible `probe Signal'd SUCCESS`** — all six
  demos regression-checked clean on the same run.

- **A seventh demo, `lantern-boot-runtime-demo` — RFC-0018's integration proof**
  (2026-10-12). Two confined programs: `keystore-service` (new `arg0` profile: an Ed25519
  key, granted SIGN-only) and `lantern-runtime/confined-runtime` (a confined
  `lantern-runtime` process hosting a real Wasm guest component whose `keystore` grant is
  `IpcKeystore` over the shared `Frame`). The runtime gets a 2 MiB heap and an `ArenaGrant`
  of four unmapped `FrameMega`s it maps itself for the deserialized `.cwasm` and guest
  linear memory. 12 of the kernel's 16 `MAX_FRAMES`. **6/6 reproducible `SUCCESS`**
  (`-m 64M`, `128M`×4, `512M`); all six earlier demos regression-clean against fully
  rebuilt program assets. `confined-runtime`'s release profile sets `strip = true`:
  unstripped, the 2.3 MB ELF pushed this image past `linker.ld`'s single reserved
  megapage (a link-time error, not a silent overlap). **Found a real `lantern-hal` bug**:
  `initial_trap_frame` set `arg0` only in the raw `a0` slot, so every program started by
  a normal context switch (rather than `enter_first_thread`) saw `arg0 == 0`. No earlier
  demo passed a nonzero `arg0` to a second-started program, so nothing showed it. The
  first symptom here was the keystore-service silently running its AEAD profile, caught
  only because the runtime checks that ENCRYPT is *refused*. Fixed in `lantern-hal` (see
  its STATUS.md); `keystore-service`'s `arg0` doc spells out the profiles.

- **An eighth demo, `lantern-boot-runtime-fs-demo` — RFC-0018's filesystem integration
  proof** (2026-10-12, same day). `store_demo`'s three-program topology (keystore-service
  in its AEAD profile ← store-service ← client) with the client replaced by
  `lantern-runtime/confined-runtime`, a confined runtime
  hosting `confined-fs-guest` over `IpcFilesystem`. **6/6 reproducible `SUCCESS`**; all
  seven earlier demos regression-clean. Sits at two kernel limits, documented in its
  loader: `MAX_FRAMES` exactly 16/16, and root `CNODE_SLOTS` 31/32 — the latter only
  because **`launch::load` now reuses one root scratch slot for an `ArenaGrant`'s whole
  pool and `Delete`s root's copy of each arena Frame after granting it** (new
  `launch::delete`). Root had no business keeping capabilities to a program's private
  arena anyway; without the reuse this demo needed 34 slots. **Found a real
  `lantern-kernel` bug**: every multi-program loader here calls `make_ready` on services
  `admin::configure` had already enqueued, so they sat in the ready queue twice and a
  stale entry later resumed a thread still blocked in `Recv`. First visible here as the
  store's decrypt failing only when the guest read the empty file before writing. Fixed
  in the kernel (`make_ready` is idempotent for an already-`Ready` thread, see its
  STATUS.md). The loaders' redundant calls are now harmless and left as they are.
- **The runtime demos hand their guest over as a signed package (2026-10-12).** New
  `ProgramSpec::package`: the launcher copies a `.lpkg` into a fresh `FrameMega`, maps it
  **read-only** at the new `launch::PACKAGE_VADDR` (`0x8c00_0000`), and drops its own
  capability. The program gets the mapping but no capability, so it can't remap or write
  it. Both runtime demos now pass `assets/probe.lpkg` / `assets/fs-probe.lpkg`
  (`lantern-sdk build` output, copied from `lantern-runtime`) with the length in `arg0`.
  The runtime verifies the signature itself, so the launcher is not trusted for those
  bytes. The arena dropped from 4 to 3 `FrameMega`s, measured as the minimum for both
  guests (with 2, Wasmtime's `mmap` runs out). That frees exactly the frame the package
  needs, so `runtime-fs-demo` is still `MAX_FRAMES` 16/16. The package and the arena pool
  now share one root scratch slot, so root `CNODE_SLOTS` is still 31/32. All 8 demos
  pass. Both runtime demos give 5/5 identical `SUCCESS` across `-m 64M`–`512M`. Feeding
  `runtime-fs-demo` a tampered, foreign-signed, or truncated package makes the runtime
  signal `FAILURE` at stage 9 every time (see `lantern-runtime/STATUS.md`).
- **Both runtime demos load the same runtime ELF (2026-11-02).**
  `assets/confined-runtime-fs.elf` is gone: the guest package's own manifest now selects the
  runtime's wiring (see `lantern-runtime/STATUS.md`), so the two demos differ only in their
  services and package. Both 5/5 `SUCCESS` across `-m 64M`–`512M`. The larger ELF (1,103 KiB)
  is embedded in this image, whose one 2 MiB megapage now has about 139 KiB left in
  `runtime-fs-demo`, a third tight limit alongside `MAX_FRAMES` 16/16 and root `CNODE_SLOTS`
  31/32.
- **Both runtime demos launch through the binder (2026-11-02, [RFC-0020](../lantern-rfcs/rfcs/0020-launch-binder.md)/[ADR-0025](../lantern-rfcs/adr/0025-launch-binder.md)).**
  A third or fourth program, `assets/launch-binder.elf`, holds the only `GRANTER_BADGE`d copy of the
  service's endpoint; the runtime gets only the binder's. `ProgramSpec::package` became
  `launch::map_package`, so one read-only `Frame` is mapped into both. Services take a new
  `BINDER_LAUNCHED` `arg0` flag; the older demos keep their first-caller grant. The image now spans
  **two kernel megapages** (`0x8040_0000` was already unused below `GENERAL_MEMORY_BASE`), and is about
  2.1 MiB in `runtime-fs-demo`. **`scripts/binder-matrix.sh`:** 14 cases under QEMU, restoring the
  assets afterwards. `runtime-fs-demo` now uses 20 of 24 `MAX_FRAMES` and 42 of 56 root `CNODE_SLOTS`.
- **Both runtime demos revoke a grant midway through (2026-11-02, [RFC-0021](../lantern-rfcs/rfcs/0021-grant-ledger-and-revocation.md)/[ADR-0026](../lantern-rfcs/adr/0026-grant-ledger-and-revocation.md)).** `grant-control`, a scripted test
  program from `lantern-shell`, holds the binder's control capability. `REVOKE` is served while the
  service is waiting on the client's next chunk. Mutation-tested: a service that answers `REVOKE` without
  revoking fails at stage 11, `Channel` taking a mid-exchange message from anyone fails at stage 12, and
  a binder serving `REVOKE` to the runtime's badge fails at stage 1. Measured in `runtime-fs-demo` at launch:
  23 of 24 Frames, 6 of 6 CNodes, 5 of 5 VSpaces, 53 of 56 root slots, so **another program needs the
  limits raised**. RFC-0021's estimate of 2 Frames for `grant-control` was low: its 8 bytes of `.data` cost a
  second megapage. Binder-path ELFs are now built with `--remap-path-prefix`, so they embed no local paths.
- **A revocation survives a reboot (2026-11-03, [RFC-0022](../lantern-rfcs/rfcs/0022-persistent-revocation-store.md)/[ADR-0027](../lantern-rfcs/adr/0027-persistent-revocation-store.md)).** Both runtime demos load `policy-store` and map one megapage of
  `virt.flash1` into it with `launch::map_device_frame`, using no new kernel mechanism. **They now need the flash attached:**
  `-drive if=pflash,format=raw,unit=1,file=<32 MiB image of 0xFF bytes>`. Without it, every grant is declined.
  `binder-matrix.sh` now has 28 cases, booting one image twice. Mutation-tested: a binder skipping `IS_REVOKED` and a store
  not writing `RECORD` each let a revoked role back on the second boot, and a binder not recording fails `grant-control`'s
  durable check at stage 12. Measured in `runtime-fs-demo` at launch: 27 of 28 Frames, 7 of 7 CNodes, 6 of 6 VSpaces, 64 of
  72 root slots, so **another program needs the limits raised**. RFC-0022's estimate of 64 root slots left no headroom, so
  `CNODE_SLOTS` went to 72.
- **Frames are now really cleared (2026-11-03).** This file and `launch.rs` said Frames were zeroed on retype, but nothing did
  it: QEMU's RAM just happens to start zeroed. On non-zero RAM, `wasm-probe`, `runtime` and `runtime-fs` all hung. Every Frame of
  ordinary memory now goes through `launch::retype_frame`, and a device Frame deliberately doesn't. `scripts/dirty-ram.sh` runs
  the 7 demos with a pass signal on patterned RAM. It covers Frames only, not other memory the launcher assumes, and it is QEMU, not real hardware.
- **Every grant is recorded first (2026-11-05, [RFC-0024](../lantern-rfcs/rfcs/0024-audit-log.md)/[ADR-0029](../lantern-rfcs/adr/0029-audit-log.md)).** `grant-control` gets a read-only audit capability and checks the chain
  and this boot's records in both runtime demos. `binder-matrix.sh` now has 47 cases, reading the log across boots with
  `lantern-shell/policy-store`'s `audit-dump` (`LANTERN_SHELL`, default `../lantern-shell`). They include an edited record, a torn
  record, a refused grant, and a consistent rewrite that a kept head catches. Mutation-tested: a binder granting without recording
  first, and a store letting the reader append, each fail at stage 12. A binder ignoring the log's refusal fails the corrupt-log case.
  Measured in `runtime-fs-demo`: 65 of 72 root slots, everything else unchanged.
- **Every use of a grant is recorded first (2026-11-10, [RFC-0025](../lantern-rfcs/rfcs/0025-audit-log-service-operations.md)/[ADR-0030](../lantern-rfcs/adr/0030-audit-log-service-operations.md)).** Both runtime demos launch `keystore-service` and
  `store-service` with `launch::AUDITED` and a writer capability each, at `SERVICE_AUDIT_CPTR`. The pre-binder demos run them
  unaudited. `keystore-service` takes its profile from `arg0`'s low byte, so a new flag can't change it. A service that can't
  record its own first-caller grant now withdraws it and keeps serving, where it used to spin, which with no preemption would
  stop every program. `binder-matrix.sh` now has 62 cases: each demo's exact sequence of uses, the quota (the `audit-quota-test`
  feature lowers it to 1), a boot across a full ring, a power cut mid-erase both ways, and a head kept from before a retirement.
  The torn-record case now tears the true last record. Mutation-tested: a service acting without `USING`, and a store trusting a
  writer's interface, each fail at stage 12. Measured in `runtime-fs-demo`: 67 of 72 root slots, everything else unchanged.

- **Interrupts, preemption and idle, in every demo (2026-11-11, [RFC-0027](../lantern-rfcs/rfcs/0027-interrupt-delivery-timer-and-idle.md)/[ADR-0031](../lantern-rfcs/adr/0031-interrupt-delivery-timer-and-idle.md)).** `launch::map_kernel_shared` maps the PLIC's two
  megapages S-mode-only. `enter_first_thread` turns interrupts and the 10 ms timer on, so every demo now runs preemptively;
  all of them, `dirty-ram.sh` and `binder-matrix.sh` pass unchanged. A new ninth image, **`lantern-boot-irq-demo`**: a confined
  `uart-driver` holds only the UART's 4 KiB page (new `launch::map_small_device_frame`: the UART's megapage also holds virtio),
  an `IrqHandler` for line 10 (`launch::irq_handler`) and a notification, and echoes what's typed. `spinner` runs first and never
  makes a system call, so the driver's first instruction already depends on preemption. With the `irq-idle` feature it parks,
  and the kernel must idle. `scripts/irq-demo.sh` types `lantern` and checks the driver's count and byte sum, the echo, and that
  QEMU used at most 0.3 s of CPU over 3 s of silence (it measured 0 ticks). Mutation-tested: a timer never armed fails the
  spinner case, and an idle that polls instead of waiting fails the CPU check.
- **The interactive system image (2026-11-11, [RFC-0026](../lantern-rfcs/rfcs/0026-trusted-path-and-consent.md)/[ADR-0032](../lantern-rfcs/adr/0032-trusted-path-and-consent.md)).** **`lantern-boot-system`** runs the shell, the binder `WITH_CONSENT`,
  `policy-store`, the audited keystore and the runtime in system mode, with no narration once the shell starts. It needs the
  flash attached. The shell gets the UART's 4 KiB page and line 10; the binder and shell share a consent `Frame`.
  `scripts/console-matrix.sh` types at the console as a person would, and checks the screen and the audit log: 14 cases,
  covering every answer, remembered ones across reboots, `revoke` and `forget`, a hostile justification, the ceiling, and
  commands refused during a prompt. Mutation-tested: a binder that never asks, and a sanitizer that passes everything. The
  audit ring moved to sectors 2 to 7, so `binder-matrix.sh`'s offsets and capacity followed; it still passes 62/62.
- **Deadlines (2026-11-12, [RFC-0028](../lantern-rfcs/rfcs/0028-deadlines-and-a-capability-clock.md)/[ADR-0033](../lantern-rfcs/adr/0033-deadlines-and-a-capability-clock.md)).** A new tenth image, **`lantern-boot-deadline-demo`**: a confined `sleeper` holds two
  `Deadline`s (`launch::deadline`), sleeps three times, and checks with `Now` that each wake came from the right deadline
  alone and never early, that a cancelled one never fires, and that one already past fires at once. `scripts/deadline-demo.sh`
  runs it beside a spinner (worst lateness about 3 ms) and with the `deadline-idle` feature (1 s sleeps, 0–1 CPU ticks over
  3 s). The system image gives the binder its deadline; `console-matrix.sh` gains a timeout case and a too-late case, with
  the `consent-limit-test` feature lowering the limit to 2 s. Mutation-tested: deadlines that never fire, an idle that
  forgets them, a `Cancel` that doesn't disarm, and a binder that ignores its timeout.
- **Process lifecycle (2026-11-13, [RFC-0030](../lantern-rfcs/rfcs/0030-process-lifecycle-faults-and-reclamation.md)/[ADR-0034](../lantern-rfcs/adr/0034-process-lifecycle-faults-and-reclamation.md)).** A new eleventh image, **`lantern-boot-lifecycle-demo`**. A confined
  `nursery`, holding an 8 MiB child `Untyped` and nothing else of the loader's, builds `lifecycle-child` 40 times from one
  4 MiB slot, through system calls alone. Each build makes a VSpace, 4 KiB pages copied in through a scratch mapping, a
  stack, a 2 MiB heap, a CNode, a scheduling context and a TCB, with `SetEntry` and a fault notification.
  - **How each child ends:** finishing with its BSS, data and heap clean, or faulting four ways (a load page fault, an
    illegal instruction, a store to its own code, a jump to nowhere). The nursery checks each with `ReadFault`, and every
    tenth round resets its whole memory instead of the slot.
  - **Why it proves reclamation:** forty children need many times the TCBs, VSpaces, Frames and page tables the kernel has,
    and each fills its slot.
  - **Results:** `scripts/lifecycle-demo.sh` passes 3/3, beside a spinner that never yields. A slot `Reset` takes 30–50 µs,
    a whole-memory one 45–60 µs. The demo is mutation-tested (see `lantern-kernel/STATUS.md`).
  - **Other changes:** the device `Untyped`s for flash and the UART are now `Untyped::device`, which the kernel never writes.
    `launch::retype_frame` no longer clears Frames itself, since the kernel does. `dirty-ram.sh` covers 8 demos and fails
    3 when kernel zeroing is switched off.
- **The system image runs the apps a person chooses (2026-11-14, [RFC-0029](../lantern-rfcs/rfcs/0029-a-confined-launcher.md)/[ADR-0035](../lantern-rfcs/adr/0035-a-confined-launcher.md)).** `lantern-boot-system` now starts six
  programs and no app: the shell, the new `launcher`, the binder (`WITH_LAUNCHER`), the policy store, `keystore-service`
  and `store-service`.
  - **Services:** the keystore runs its new system profile, with an app signing key and the store's sealing key. The
    store runs `MANY_CLIENTS`. Both have one channel per app slot, made here from system memory, mapped into them for good,
    and handed to the launcher.
  - **The launcher** holds a 72 MiB `Untyped` for apps, the package set (`probe.lpkg`, `fs-probe.lpkg`, in
    `launch::map_set`'s format, shared with the binder), the runtime's ELF, and boot-minted badges for registering and for
    each slot.
  - **Before any app:** 104 root slots, 36 Frames, 7 CNodes, 6 VSpaces, 7 TCBs and 29 page tables. The image needs
    `-m 256M`.
  - **`console-matrix.sh`: 21 cases.** Every app is started with `run`. New cases cover:
    - `apps`, and unknown names;
    - the filesystem app twice;
    - 7 runs across 4 slots, each grant ending with its app;
    - with the `launcher-hold-test` feature, four apps at once, their grants in `grants`, and "no room" for a fifth;
    - a tampered package that's neither listed nor run.
- **Storage (2026-11-14, [RFC-0031](../lantern-rfcs/rfcs/0031-storage-a-block-driver-and-the-store-on-disk.md)/[ADR-0036](../lantern-rfcs/adr/0036-storage-a-block-driver-and-the-store-on-disk.md)).** Two new confined programs in the system image:
  - **`blk-driver`**: virtio-blk over modern virtio-mmio, with DMA from a 2 MiB DMA `Untyped`. It parses nothing from the
    disk and is trusted with memory, since there's no IOMMU.
  - **`volume`**: reads the GPT and serves each client its partition, with every sector checked (`lantern_volume::route`,
    2 tests).

  Other changes:
  - **`store-service`** gains `ON_DISK`: two image slots, the newest that verifies loaded at start, and each write saved
    before it's answered `OK`.
  - **`tools/mkdisk`** (`lantern-mkdisk`) writes the disk, and `fdisk` reads its GPT.
  - **Boot** finds the device by probing the virtio-mmio slots, and the system image needs a disk and
    `-global virtio-mmio.force-legacy=false`.
  - **`console-matrix.sh`: 25 cases**, each with a disk. New ones:
    - a file outlives a reboot;
    - a torn newest image falls back to the one before;
    - a store with no image that verifies starts empty;
    - a tampered package on the disk is neither listed nor run.

  Mutation-tested: a volume without its range check, a store image loaded without its seal or its digest, a kernel that
  gives any Frame's address, and a store that answers before saving.
- **Installing: LanternOS boots from its disk (2026-11-14, [RFC-0032](../lantern-rfcs/rfcs/0032-installing-a-bootable-disk.md)/[ADR-0037](../lantern-rfcs/adr/0037-installing-a-bootable-disk.md)).**
  - **`efi-loader`:** a UEFI application that places `\LANTERN\BOOT.ELF` at `0x8020_0000` and jumps to it, with
    OpenSBI's contract. `lib.rs` holds the placement and its checks, with 2 tests.
  - **`tools/elf2efi`:** position-independent ELF to PE32+, with base relocations (2 tests).
  - **`tools/mkdisk`:**
    - `--bootable` adds an EFI System Partition, written by its own FAT16 writer with long names (2 tests; `fsck.fat`
      passes it).
    - Every disk gets a policy partition.
    - `--update` rewrites only the packages.
  - **The system image:** its policy store is on the disk.
  - **`scripts/make-image.sh`** builds an installable `lantern.img`.
  - **`scripts/boot-disk.sh`:** EDK2 boots it with no `-kernel`, and a reboot keeps both a remembered decision and a
    file.
  - **`console-matrix.sh`:** 25 cases, now with the audit log read from the disk, and each boot waiting for its first
    records to reach it.
- **Provenance (2026-11-15, [RFC-0033](../lantern-rfcs/rfcs/0033-provenance-for-data-at-rest.md)/[ADR-0038](../lantern-rfcs/adr/0038-provenance-for-data-at-rest.md)).** `store-service` records each grant's principal, counts its starts, and answers
  the shell's reader badge. The system image gives the shell that badge. `console-matrix.sh` gains a case: `files`
  names the app that wrote, and keeps it across a reboot (26 cases).
- **Local inference and a file assistant (2026-11-16, [RFC-0034](../lantern-rfcs/rfcs/0034-local-inference-and-a-file-assistant.md)/[ADR-0039](../lantern-rfcs/adr/0039-local-inference-and-a-file-assistant.md)).**
  - New `inference-service`: the model read from the disk's model partition through the volume, its BLAKE3 digest checked
    against `assets/model.digest`, then served to the binder's grants, each call recorded first. Its grant table is a
    host-tested library (3 tests).
  - The volume serves the model partition read-only (badge 5); `lantern-mkdisk --model` writes it (32 MiB, after the
    policy store's, so the other partitions don't move); new host tool `tools/mkmodel`; `scripts/get-model.sh` downloads
    and pins the model. `make-image.sh` includes it and the file assistant's package, unless `LANTERN_NO_MODEL=1`.
  - `store-service` serves the shell's `write` and `read` on their own channel, both audited, and makes the files the
    policy names.
  - **Found and fixed:** `keystore-service`'s request buffer was 256 bytes, so the store couldn't seal a file over about
    190 bytes. It now holds a full block's request.
  - `console-matrix.sh` gains 5 cases (31): the assistant granted, the model declined, text that tells the model what to
    do, a changed model and none. `boot-disk.sh` runs the assistant on both boots.
- **Networking and pairwise identities (2026-11-16, [RFC-0035](../lantern-rfcs/rfcs/0035-pairwise-network-identities.md)/[ADR-0040](../lantern-rfcs/adr/0040-pairwise-network-identities.md)).**
  - New confined programs: `rng-driver` (virtio-rng), `net-driver` (virtio-net, parses nothing), `net` (IPv4/UDP via
    `lantern-network`, holds no key), and `wallet` (its root sealed on the new wallet partition, pairwise identities,
    Noise sessions, every use audited; its grant table and sealed-root format are a host-tested library, 4 tests). A
    shared `virtio` crate for the two new drivers. Without the devices, both drivers refuse every request.
  - `keystore-service` grants the wallet a sealing key of its own, once, by its badge, whichever of it and the store calls
    first.
  - `lantern-mkdisk` adds a 1 MiB wallet partition; disks are 128 MiB by default. New host tool `tools/peer`, a test peer
    using `snow`. New `scripts/net-matrix.sh`, 6 cases, against two of them.
  - The system image takes 228 root slots and 95 Frames before any app; the kernel's limits were raised to match.
## Next
- `x86-64` boot: a separate, harder bring-up problem (real → protected → long mode, GDT/TSS
  setup) — deferred, matching how `lantern-hal`'s trap entries were sequenced.
- Measured boot / kernel-image signature verification (RFC-0007/ADR-0011 primitives are
  ready) — deferred: Phase 1 links `lantern-kernel` directly as a library rather than
  loading/verifying a separate signed image, since there's no separate image and no exit
  criterion needing that trust chain yet.
- Decide the minimum required hardware root of trust. Phase 4, on
  [RFC-0023](../lantern-rfcs/rfcs/0023-hardware-key-custody-in-phase-4.md)'s checklist.
- Root-cause the `wfi` crash properly, once there's a reason to need real `wfi`/interrupt
  handling (i.e. once `lantern-hal` gains timer/interrupt-controller support).
- ~~Real physical memory discovery (from the DTB `boot_main` already receives)~~ —
  **done 2026-09-06** (`src/fdt.rs`). A minimal, hand-written FDT reader (same
  narrow-scope / from-scratch / bounds-checked discipline as `src/elf.rs`, per RFC-0008's
  TCB-impact reasoning): validates the header, walks the structure block once, reads the
  root's `#address-cells`/`#size-cells`, returns `(base, size)` from the first `/memory`
  node's `reg`. `boot_main` (both binaries) reads it from the `a1` DTB pointer and passes
  the RAM end to `loader::run`, which sizes its memory-backed `Untyped` from
  `pmm::GENERAL_MEMORY_BASE` (still fixed — tied to `linker.ld`) up to the discovered end,
  megapage-aligned. `pmm::GENERAL_MEMORY_END` is now only the fallback when the tree is
  unreadable. 6 host tests (crafted DTBs: 2/2 and 1/1 cells, 64-bit fields, bad magic,
  truncation, no-memory-node → error not guess). Confirmed under QEMU at `-m 64M`, `128M`
  (default), `256M`, `512M` — the loader adapts; both demos still pass. This was the
  prerequisite [RFC-0018](../lantern-rfcs/rfcs/0018-confined-execution-port.md)/[ADR-0022](../lantern-rfcs/adr/0022-confined-service-model-and-call-transport.md)
  named for the launcher (N programs, each with its own VSpace/heap/Wasm memories).
- Automate rebuilding/embedding `assets/hello-service.elf` (a `build.rs` invoking `cargo
  build` for `hello-service/` was considered and deliberately deferred — real, meaningful
  nested-cross-compilation complexity for a manual step that's simple and rare today; revisit
  if `hello-service/` starts changing often) — currently a documented manual step (see
  "Done").
- Switch back to 4 KiB pages (`lantern-hal`'s `map`, already correct and host-tested) once
  the QEMU 3-level-walk limitation is resolved — `map_megapage`'s 2 MiB granularity is a
  documented environment workaround, not the intended long-term page size.
- ~~A real root-task crate, and/or loading from a real block device instead of
  `include_bytes!`, once `lantern-boot` needs to load more than one fixed program; unify
  `loader.rs`/`broker_demo/loader.rs` into one shared launch module~~ — **the unification
  and the data-driven `N`-ary launch description are done, 2026-09-12** (`src/launch.rs`,
  see "Done" above). Still open: both demos still embed their ELFs via `include_bytes!`
  and still hand-write their own `[ProgramSpec; 2]` in source — a real root-task/launch
  description that isn't compiled in (loading from a block device, or a data file
  `lantern-sdk`-style) is unstarted, and only matters once something other than a fixed
  demo needs to pick its own launch set. ~~The shared-`Frame` half of the launcher (ADR-0022
  Part 2)~~ — **done 2026-09-13**, `launch::map_shared_frame` (see "Done" above).
- ~~Wire `lantern_capabilities::Broker`'s actual Rust API into a real confined program~~ —
  **done 2026-09-05.** `Broker` now has a `BrokerBackend` trait with an `Abi` (confined,
  `lantern-abi`-only) and a `KernelBackend` (`&mut KernelState`) impl;
  [RFC-0018](../lantern-rfcs/rfcs/0018-confined-execution-port.md)/[ADR-0022](../lantern-rfcs/adr/0022-confined-service-model-and-call-transport.md).
  `broker-service` constructs a real `Broker` with the `Abi` backend and runs its `mint` /
  `grant_via_reply` under QEMU. `Keystore`/`Store` still thread a `KernelBackend` internally
  — moving *their* logic (and request/reply wire protocols) into confined programs is the
  remaining ADR-0022 Part 1 work.

## Blocked on
- Nothing for further `riscv64` loader work. `x86-64` boot and measured-boot/verification
  are deferred by choice, not blocked.

//! A minimal, genuinely standalone riscv64 ELF binary — loaded from its own
//! independently compiled bytes by `lantern-boot`'s keystore demo
//! (`../src/keystore_demo/loader.rs`).
//!
//! Runs a **real, confined [`lantern_crypto::Keystore`]** — the RFC-0018/
//! ADR-0022 Part 1 confined-service port, applied to the keystore for the
//! first time (`broker-service` already proved the pattern for the generic
//! [`lantern_capabilities::Broker`] itself). Two phases:
//!
//! 1. **One live access-grant round** — `Recv`s a client's `Call`
//!    (registering its own reply destination, `broker-client`'s exact
//!    convention), then `Keystore::request_key_access` +
//!    `Keystore::deliver_grant_via_reply` (via the confined [`Abi`] backend —
//!    real `ecall`s, `Broker::mint`'s own `Rights::GRANT` check included)
//!    mint and hand over a badge scoped to this demo's one AEAD key. Stands
//!    in for the real launch-binder flow
//!    ([RFC-0015](../../lantern-rfcs/rfcs/0015-capability-manifest-format.md)/`lantern-shell`,
//!    explicitly out of ADR-0022's scope) — what this demo actually exists to
//!    prove is Phase 2, not this grant step (already proven separately by
//!    `broker_demo`).
//! 2. **An [RFC-0019](../../lantern-rfcs/rfcs/0019-confined-service-call-protocol.md)/
//!    [ADR-0024](../../lantern-rfcs/adr/0024-confined-service-call-protocol.md)
//!    `Recv` loop** serving SIGN/ENCRYPT/DECRYPT over
//!    [`lantern_abi::frame::Channel`] and a real shared `Frame`
//!    ([ADR-0022](../../lantern-rfcs/adr/0022-confined-service-model-and-call-transport.md)
//!    Part 2) — `lantern_crypto::wire::handle_request` does the actual
//!    parsing/dispatch (reviewed and unit-tested in `lantern-crypto` itself,
//!    not re-derived here). Both phases use the **same** endpoint: the
//!    client's granted capability is a badged copy of it (`Broker::mint`
//!    attenuates from `ENDPOINT_CPTR` itself, not a separate stand-in
//!    resource — this program's own retained authority *is* the thing being
//!    scoped and handed out, the realistic shape ADR-0022 describes).
//!
//! **`arg0` picks which one key this instance holds and grants** — the one
//! piece of launch-time configuration it takes: [`PROFILE_AEAD`] (an AEAD key,
//! ENCRYPT|DECRYPT; `keystore_demo`/`store_demo`) or [`PROFILE_SIGNING`] (an
//! Ed25519 key, SIGN only; `runtime_demo`, where the client is a confined
//! `lantern-runtime` hosting a guest component that only ever signs). The
//! [`grant::BINDER_LAUNCHED`] flag drops phase 1: this instance then grants only
//! over [RFC-0020](../../lantern-rfcs/rfcs/0020-launch-binder.md)'s `GRANT`, from
//! the launch binder, and never to its first caller. In every mode, a `GRANT`
//! from anyone else is refused `ACCESS`.
//!
//! **[`PROFILE_SYSTEM`]** ([RFC-0029](../../lantern-rfcs/rfcs/0029-a-confined-launcher.md)) serves the interactive
//! system's many apps. It holds both keys: the signing key (`KeyId` 0), which the binder grants to apps, and the AEAD key
//! (`KeyId` 1), granted once to its first caller, the store. It then has one channel per app slot, at
//! `FRAME_VADDR + slot × 4 KiB`, and the store's after them. Each badge it mints is tied to the channel the binder's
//! `GRANT` named (`frame::ChannelMap`), and is served on that channel only; a badge with no channel is refused. So an app
//! can never reach another app's channel.
//!
//! The [`grant::AUDITED`] flag ([RFC-0025](../../lantern-rfcs/rfcs/0025-audit-log-service-operations.md))
//! makes this instance record every use of a grant in the policy store's audit log, through
//! [`policy::audited`], before the operation runs, and its own first-caller grant before delivering
//! it. An operation the log refuses doesn't run, and the client gets `FAILED`.

#![no_std]
#![no_main]
#![forbid(unsafe_op_in_unsafe_fn)]

use lantern_abi::block::{Client, SECTOR};
use lantern_abi::frame::{self, status, Channel, ChannelMap, Interloper};
use lantern_abi::grant::{self, Incoming};
use lantern_abi::policy::{self, event, AuditEntry};
use lantern_abi::sys::{self, Received};
use lantern_capabilities::Abi;
use lantern_crypto::{KeyId, KeyOps, Keystore};
use lantern_keystore_service::{read_sector, write_sector, MachineSeed, Purpose, Sector, SEED_LEN};

lantern_abi::entry!(run);

/// Root's own CNode capability, granted here at boot (`CNodeInvoke::CopyCross`
/// from the loader) so the keystore can invoke `Mint` on itself — matches
/// `broker-service`'s identical convention.
const SELF_CNODE_CPTR: usize = 0;
/// The endpoint both this program and `keystore-client` hold a capability
/// to — also `Broker::mint`'s attenuation source (see the module doc).
const ENDPOINT_CPTR: usize = 1;
/// Scratch slot the minted, badged copy lands in before `Reply` transfers it.
const SCRATCH_CPTR: usize = 3;
/// The policy store's endpoint under `KEYSTORE_WRITER_BADGE`, when launched [`grant::AUDITED`].
const AUDIT_CPTR: usize = 5;
/// With [`PROFILE_SYSTEM`], for the machine seed: the volume, the random-number driver, and where to report a failure.
const VOLUME_CPTR: usize = 6;
const RNG_CPTR: usize = 7;
const FAILURE_CPTR: usize = 8;
const VOLUME_VADDR: usize = 0x9001_0000;
/// Where the loader mapped this program's half of the shared `Frame` — must
/// match `keystore-client`'s own constant.
const FRAME_VADDR: usize = 0x9000_0000;

/// Fixed key material, for the single-service demo images only: [`PROFILE_SYSTEM`] never uses it, and takes every key
/// from its machine's own seed. A real deployment sources this from a
/// hardware root of trust once `lantern-hal` has one — ADR-0011's "OS CSPRNG
/// seeded from hardware entropy" is still `lantern-crypto/STATUS.md`'s
/// "Blocked on"; `Keystore::generate_aead_key` already takes caller-supplied
/// bytes for exactly this reason (this crate's own top-level doc).
const DEMO_AEAD_SEED: [u8; 32] = [0x42; 32];

/// Demo-only fixed Ed25519 seed, same caveat as [`DEMO_AEAD_SEED`].
const DEMO_SIGNING_SEED: [u8; 32] = [0x24; 32];

/// `arg0` values — see the module doc. Must match each loader's own constant.
const PROFILE_AEAD: usize = 0;
const PROFILE_SIGNING: usize = 1;
const PROFILE_SYSTEM: usize = 2;
/// With [`PROFILE_SYSTEM`]: one channel per app slot, then the store's, the wallet's and the archiver's.
const CHANNELS: usize = grant::APP_SLOTS + 3;
const STORE_CHANNEL: u8 = grant::APP_SLOTS as u8;
/// [RFC-0035](../../lantern-rfcs/rfcs/0035-pairwise-network-identities.md): the wallet seals its root under a key of its
/// own, granted once to whoever calls under this badge, which only the wallet holds.
const WALLET_CHANNEL: u8 = grant::APP_SLOTS as u8 + 1;
const WALLET_BADGE: u64 = lantern_abi::identity::KEYSTORE_BADGE;
/// [RFC-0038](../../lantern-rfcs/rfcs/0038-signed-models-and-kept-audit-history.md): the archiver seals exported audit
/// history under a key of its own, granted the same way.
const ARCHIVER_CHANNEL: u8 = grant::APP_SLOTS as u8 + 2;
const ARCHIVER_BADGE: u64 = lantern_abi::archive::KEYSTORE_BADGE;

/// A system program sealing under a key of its own, granted once, by its badge, whenever it first calls: the wallet's
/// root (RFC-0035), the archiver's history (RFC-0038).
struct Fixed {
    badge: u64,
    key: KeyId,
    channel: u8,
    granted: bool,
}
const CHANNEL_STRIDE: usize = 0x1000;
/// Live grants with a channel. Matches `lantern_crypto`'s own grant capacity.
const MAPPED_GRANTS: usize = 32;
/// The profile is `arg0`'s low byte; every flag (`grant::BINDER_LAUNCHED`, `grant::AUDITED`) is above it.
const PROFILE_MASK: usize = 0xff;

/// The largest reassembled argument served (RFC-0019's "a fixed maximum reassembled argument size per op"): the store's
/// ENCRYPT or DECRYPT of a full block, 256 bytes, with its nonce, its 32-byte AAD, a tag and their length prefixes.
///
/// It was 256, which fit the probes' small payloads but not a full block: the store refused every file over about 190
/// bytes, though it promises 256 ([RFC-0034](../../lantern-rfcs/rfcs/0034-local-inference-and-a-file-assistant.md) found
/// it, when the file assistant first wrote a long answer).
const REQUEST_CAP: usize = BLOCK_MAX + 4 + lantern_crypto::aead::NONCE_LEN + 4 + lantern_crypto::hash::HASH_LEN + 4 + lantern_crypto::aead::TAG_LEN;
/// `lantern_filesystem::MAX_BLOCK_LEN`, which this crate doesn't link.
const BLOCK_MAX: usize = 256;

fn run(arg0: usize) -> ! {
    let mut keystore = Keystore::new(SELF_CNODE_CPTR);
    let system = arg0 & PROFILE_MASK == PROFILE_SYSTEM;
    // The system's keys are this machine's own. Without a seed there are none: it never falls back on a constant.
    let machine = system.then(|| machine_seed().unwrap_or_else(|step| refuse_all(step)));
    let machine_key = |purpose| machine.as_ref().expect("the system profile").key(purpose);
    let (key, ops) = match arg0 & PROFILE_MASK {
        PROFILE_SIGNING => (keystore.generate_signing_key(DEMO_SIGNING_SEED), KeyOps::SIGN),
        PROFILE_AEAD => (keystore.generate_aead_key(DEMO_AEAD_SEED), KeyOps::ENCRYPT.union(KeyOps::DECRYPT)),
        PROFILE_SYSTEM => {
            // `KeyId` 0, as `lantern-shell`'s `POLICY` names it for apps; the store's key after it.
            keystore.generate_signing_key(machine_key(Purpose::AppSigning)).unwrap();
            (keystore.generate_aead_key(machine_key(Purpose::Store)), KeyOps::ENCRYPT.union(KeyOps::DECRYPT))
        }
        _ => panic!("keystore-service: unknown arg0 profile"),
    };
    let key = key.unwrap();
    let mut channels = ChannelMap::<MAPPED_GRANTS>::default();
    let mut backend = Abi;
    let audited = arg0 & grant::AUDITED != 0;

    // With the system profile, the wallet's sealing key, then the archiver's, after the store's (RFC-0035, RFC-0038).
    let mut fixed: [Option<Fixed>; 2] = if system {
        [
            Some(Fixed { badge: WALLET_BADGE, key: keystore.generate_aead_key(machine_key(Purpose::Wallet)).unwrap(), channel: WALLET_CHANNEL, granted: false }),
            Some(Fixed { badge: ARCHIVER_BADGE, key: keystore.generate_aead_key(machine_key(Purpose::Archive)).unwrap(), channel: ARCHIVER_CHANNEL, granted: false }),
        ]
    } else {
        [None, None]
    };
    drop(machine);
    let aead = KeyOps::ENCRYPT.union(KeyOps::DECRYPT);

    // Phase 1: one client Call's, registering its own reply-leg destination;
    // grant it `ops` on the one demo key. With the system profile, that client is the store. The wallet may call first:
    // its badge says it's the wallet, and it gets its own key, not the store's.
    if arg0 & grant::BINDER_LAUNCHED == 0 || system {
        loop {
            let Ok(received) = sys::recv(ENDPOINT_CPTR) else { continue };
            if let Some(f) = fixed.iter_mut().flatten().find(|f| f.badge == received.badge && !f.granted) {
                f.granted = fixed_grant(&mut keystore, &mut backend, &mut channels, f.key, aead, f.channel, audited);
                continue;
            }
            fixed_grant(&mut keystore, &mut backend, &mut channels, key, ops, if system { STORE_CHANNEL } else { 0 }, audited);
            break;
        }
    }

    // Phase 2: serve RFC-0019 wire requests on the same endpoint — the
    // client's granted capability is a badged copy of it.
    //
    // SAFETY: the loader mapped `FRAME_VADDR..+FRAME_LEN` read/write into
    // this program's own VSpace before its first instruction ran
    // (`keystore_demo/loader.rs`'s `map_shared_frame` call).
    // With the system profile, the loader mapped every channel's Frame, `CHANNEL_STRIDE` apart. Otherwise only channel
    // 0 exists, and only it is ever used.
    let mut all: [Channel; CHANNELS] =
        // SAFETY: as above, for each channel the loader mapped; an unmapped one is never reached.
        core::array::from_fn(|c| unsafe { Channel::new(ENDPOINT_CPTR, (FRAME_VADDR + c * CHANNEL_STRIDE) as *mut u8) });
    loop {
        let Ok(received) = sys::recv(ENDPOINT_CPTR) else { continue };
        if received.tag.extra_caps == 2 {
            if let Some(f) = fixed.iter_mut().flatten().find(|f| f.badge == received.badge && !f.granted) {
                f.granted = fixed_grant(&mut keystore, &mut backend, &mut channels, f.key, aead, f.channel, audited);
                continue;
            }
        }
        match grant::classify(&received) {
            Incoming::Data => {
                let Some(channel) = (if system { channels.channel_for(received.badge) } else { Some(0) }) else {
                    // No channel: a badge this service never tied to one. Nothing can be written back, so the label
                    // alone refuses it.
                    let _ = sys::reply_with_label(status::ACCESS as u32, [0, 0, 0]);
                    continue;
                };
                let channel = &mut all[channel as usize];
                let mut request = [0u8; REQUEST_CAP];
                let mut others = Others { keystore: &mut keystore, backend: &mut backend, channels: &mut channels, system };
                if let Ok((op, len)) = channel.recv_request(received, &mut request, &mut others) {
                    let mut reply = [0u8; REQUEST_CAP];
                    let mut handle =
                        || lantern_crypto::wire::handle_request(&keystore, received.badge, op, &request[..len], &mut reply);
                    // A badge this keystore never minted names no grant, and `handle_request` refuses it.
                    // The archiver's sealing isn't recorded in the log it seals: each export would add a quarter of a sector
                    // of records about itself, and use up its grant's quota at once (RFC-0038). Its grant is recorded.
                    let archiver_key = fixed[1].as_ref().map(|f| f.key);
                    let (status, reply_len) = match keystore.key_for_badge(received.badge) {
                        Some(key) if audited && Some(key) != archiver_key => {
                            let using = AuditEntry {
                                object: key.raw(),
                                ops: op_bit(op),
                                subject: [received.badge, len as u64],
                                ..AuditEntry::default()
                            };
                            policy::audited(AUDIT_CPTR, &using, handle).unwrap_or((status::FAILED, 0))
                        }
                        _ => handle(),
                    };
                    let mut others = Others { keystore: &mut keystore, backend: &mut backend, channels: &mut channels, system };
                    let _ = channel.reply(status, &reply[..reply_len], received.badge, &mut others);
                }
                // `recv_request`'s `Err` path has already sent `INVALID` itself.
            }
            _ => Others { keystore: &mut keystore, backend: &mut backend, channels: &mut channels, system }.serve(received),
        }
    }
}

/// [RFC-0041](../../lantern-rfcs/rfcs/0041-root-of-trust-on-the-k3.md) step 3: this machine's seed, from its sector on the
/// disk, or made now if the sector is blank. A new one is on the disk, and read back, before any key comes from it. The
/// step that failed, otherwise: a disk with no place for one, a sector that holds something else, or no randomness.
fn machine_seed() -> Result<MachineSeed, usize> {
    // SAFETY: the loader mapped the channel shared with the volume read/write at VOLUME_VADDR.
    let mut volume = Client { channel: unsafe { Channel::new(VOLUME_CPTR, VOLUME_VADDR as *mut u8) } };
    let mut sector = [0u8; SECTOR];
    volume.read(0, &mut sector).map_err(|_| 1usize)?;
    match read_sector(&sector) {
        Sector::Kept(seed) => return Ok(MachineSeed::from_random_bytes(seed)),
        Sector::Unknown => return Err(2),
        Sector::Empty => {}
    }
    let mut seed = [0u8; SEED_LEN];
    if !lantern_abi::net::fill_random(RNG_CPTR, &mut seed) {
        return Err(3);
    }
    write_sector(&seed, &mut sector);
    volume.write(0, &sector).map_err(|_| 4usize)?;
    volume.read(0, &mut sector).map_err(|_| 5usize)?;
    if read_sector(&sector) != Sector::Kept(seed) {
        return Err(5);
    }
    Ok(MachineSeed::from_random_bytes(seed))
}

/// Tells the shell, then refuses every request, for good: nothing is signed or sealed without a key of this machine's own.
fn refuse_all(step: usize) -> ! {
    let _ = sys::signal_with(FAILURE_CPTR, step, 0);
    loop {
        if sys::recv(ENDPOINT_CPTR).is_ok() {
            let _ = sys::reply_with_label(status::FAILED as u32, [status::FAILED as usize, 0, 0]);
        }
    }
}

/// A fixed infrastructure grant, to the caller now waiting on this program: `ops` on `key`, tied to `channel`. Recorded
/// after minting, since the badge is the record, and before delivering: an unrecorded grant never reaches its holder. It's
/// withdrawn instead, and the caller told, and this service goes on serving. `true` if delivered.
fn fixed_grant(
    keystore: &mut Keystore,
    backend: &mut Abi,
    channels: &mut ChannelMap<MAPPED_GRANTS>,
    key: KeyId,
    ops: KeyOps,
    channel: u8,
    audited: bool,
) -> bool {
    let minted = keystore.request_key_access(backend, key, ops, ENDPOINT_CPTR, SCRATCH_CPTR).ok();
    let recorded = minted.filter(|&badge| {
        let entry = AuditEntry {
            event: event::SERVICE_GRANTED,
            object: key.raw(),
            ops: ops.bits(),
            subject: [badge, 0],
            ..AuditEntry::default()
        };
        !audited || policy::append(AUDIT_CPTR, &entry) == Ok(status::OK)
    });
    let recorded = recorded.filter(|&badge| channels.bind(badge, channel, |_| false));
    let delivered = recorded.is_some_and(|_| keystore.deliver_grant_via_reply(backend, SCRATCH_CPTR, (0, 0)).is_ok());
    if !delivered {
        if let Some(badge) = minted {
            let _ = keystore.revoke_access(badge);
        }
        let _ = grant::reply_status(status::FAILED);
    }
    // `Reply` copies a transferred capability; a later `GRANT` needs this slot empty.
    let _ = sys::cnode::delete(SELF_CNODE_CPTR, SCRATCH_CPTR);
    delivered
}

/// Everything that isn't the data client: served the same way whether this program is idle or
/// waiting on a client's next chunk (RFC-0021). All of it stays off the shared `Frame`.
struct Others<'a> {
    keystore: &'a mut Keystore,
    backend: &'a mut Abi,
    channels: &'a mut ChannelMap<MAPPED_GRANTS>,
    system: bool,
}

impl Interloper for Others<'_> {
    fn serve(&mut self, received: Received) {
        match grant::classify(&received) {
            Incoming::Grant { object, ops, channel, .. } => {
                // With the system profile, every grant is for an app slot's channel, which the binder names.
                let channel = match (self.system, channel) {
                    (false, _) => None,
                    (true, Some(c)) if c < grant::APP_SLOTS => Some(c as u8),
                    (true, _) => {
                        let _ = grant::reply_status(status::INVALID);
                        return;
                    }
                };
                serve_grant(self.keystore, self.backend, self.channels, object, ops, channel)
            }
            Incoming::Revoke { badge } => {
                let status = if self.keystore.revoke_access(badge).is_ok() { status::OK } else { status::INVALID };
                let _ = grant::reply_status(status);
            }
            Incoming::ForgedGrant => {
                let _ = grant::reply_status(status::ACCESS);
            }
            Incoming::Data => frame::reply_busy(),
        }
    }

    fn still_allowed(&self, badge: u64) -> bool {
        !self.keystore.is_revoked(badge)
    }
}

/// The [`KeyOps`] bit a wire op uses, which is what the audit log records. 0 for an op that doesn't exist,
/// which `handle_request` refuses as `INVALID`, and the log then shows as `USE_FAILED`.
fn op_bit(op: u16) -> u8 {
    match op {
        lantern_crypto::wire::OP_SIGN => KeyOps::SIGN.bits(),
        lantern_crypto::wire::OP_ENCRYPT => KeyOps::ENCRYPT.bits(),
        lantern_crypto::wire::OP_DECRYPT => KeyOps::DECRYPT.bits(),
        _ => 0,
    }
}

/// RFC-0020's `GRANT`: mint exactly `ops` on `object` and hand the badge back. The
/// checks that matter (the key exists, isn't destroyed, and supports `ops`) are
/// `request_key_access`'s own.
fn serve_grant(
    keystore: &mut Keystore,
    backend: &mut Abi,
    channels: &mut ChannelMap<MAPPED_GRANTS>,
    object: usize,
    ops: usize,
    channel: Option<u8>,
) {
    let request = u16::try_from(object)
        .ok()
        .zip(u8::try_from(ops).ok().filter(|&bits| bits != 0).and_then(KeyOps::from_bits));
    let Some((object, ops)) = request else {
        let _ = grant::reply_status(status::INVALID);
        return;
    };
    // Room for the badge's channel first, so a badge is never delivered without one.
    if channel.is_some() && !channels.has_room(|b| keystore.is_revoked(b)) {
        let _ = grant::reply_status(status::FAILED);
        return;
    }
    let granted = keystore.request_key_access(backend, KeyId::from_raw(object), ops, ENDPOINT_CPTR, SCRATCH_CPTR).and_then(|badge| {
        if let Some(c) = channel {
            channels.bind(badge, c, |b| keystore.is_revoked(b));
        }
        keystore.deliver_grant_via_reply(backend, SCRATCH_CPTR, (status::OK as usize, badge as usize))
    });
    if granted.is_err() {
        let _ = grant::reply_status(status::INVALID);
    }
    // `Reply` copies a transferred capability; the next `GRANT` needs this slot empty.
    let _ = sys::cnode::delete(SELF_CNODE_CPTR, SCRATCH_CPTR);
}

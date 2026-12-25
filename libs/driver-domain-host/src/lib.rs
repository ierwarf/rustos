//! Host-owned control plane for RustOS Linux driver domains.
//!
//! The L0 host is the only authority that binds a KVM guest identity to a
//! DVM image/control contract plus the narrow L0-owned event relay.
//!
//! A driver domain is never allowed to address RustOS directly.  It reports a
//! versioned, allowlisted event to L0 over vsock; L0 validates it and writes a
//! fixed binary frame to RustOS's dedicated virtual transport.  High bandwidth
//! devices (network, block, GPU) need their own paravirtual backends and must
//! not be tunneled through this control relay.
//!
//! - **Owner:** L0 owns DVM launch identity, private control leases, event
//!   admission, and host-side single-producer input-ring publication.
//! - **Boundary:** Guest vsock frames, QMP state, image metadata, and shared
//!   ring control words are untrusted until version, identity, and bounds checks.
//! - **Lifecycle:** Create immutable launch state, authenticate one live lease,
//!   publish bounded events, revoke exact generations, and reap every resource.
//! - **Concurrency:** Host mutexes and aligned Acquire/Release atomics serialize
//!   lease transitions and the shared input-ring producer/consumer protocol.
//! - **Failure:** Timeout, generation drift, malformed input, full rings, and
//!   child failure revoke or backpressure without advancing shared ownership.
//! - **Forbidden:** No guest-chosen host path, direct RustOS authority, stale
//!   lease reuse, bytewise access to live atomic words, or unbounded queueing.
//! - **Evidence:** Driver-domain host tests, DVM input model, and KVM recovery.

pub mod ivshmem;
pub use ivshmem::{IvshmemDoorbellServer, IvshmemInputProducer};

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::mem::{align_of, size_of};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use sha2::{Digest, Sha256};
pub use driver_domain_protocol::{
    DVM_BLOCK_DATA_SLOT_BYTES, DVM_BLOCK_KNOWN_FEATURES, DVM_BLOCK_QUEUE_DEPTH,
    DVM_BLOCK_REQUIRED_FEATURES, DVM_INPUT_RING_APERTURE_BYTES, DVM_INPUT_RING_CONSUMER_OFFSET,
    DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET, DVM_INPUT_RING_FLAG_POLICY_CONSUMER_READY,
    DVM_INPUT_RING_FLAG_RUSTOS_READY, DVM_INPUT_RING_FLAGS_OFFSET, DVM_INPUT_RING_HEADER_BYTES,
    DVM_INPUT_RING_PRODUCER_OFFSET, DVM_INPUT_RING_RECORD_BYTES, DVM_INPUT_RING_SLOT_COUNT,
    DvmInputFrameError, DvmInputRingHeader, LINUX_EVDEV_KEY_MAX, RUSTOS_INPUT_FRAME_BYTES,
    RUSTOS_POINTER_BUTTON_MASK, RUSTOS_POINTER_POSITION_MAX_X, RUSTOS_POINTER_POSITION_MAX_Y,
    RustosInputFrame,
};

/// The DVM control listener port is derived from the owner-private per-launch
/// secret.  It is an endpoint capability, not a stable service discovery port:
/// an ordinary process sharing the DVM CID cannot hold the listener's setup
/// slot unless it can first read that root-only launch secret.
pub const CONTROL_PORT_FLOOR: u32 = 49_152;
pub const MAX_CONTROL_FRAME: usize = 4 * 1024;
pub const LINUX_DVM_ROLE: &str = "linux-driver-domain";

const INPUT_RELAY_MAX_SEQUENCE: u32 = u32::MAX - 1024;
const INPUT_STREAM_REQUEST_ID: u32 = 6;
// The Linux DVM relay coalesces relative pointer samples to 125Hz; L0 still
// enforces the resulting physical transport budget against a compromised or
// buggy DVM before it commits the fixed shared-memory input ring.
const INPUT_RELAY_MAX_FRAMES_PER_SECOND: u32 = 256;
/// A full fixed ring is backpressure, not permission to drop user input. The
/// relay may wait only within the end-to-end input latency bound before it
/// fails closed with a transport-health diagnosis.
const INPUT_RING_CREDIT_TIMEOUT: Duration = Duration::from_millis(50);

/// The shared wire record stays byte-addressed; only its concurrent control
/// words are viewed through aligned atomics.
const fn input_ring_atomic_control_layout_is_valid() -> bool {
    DVM_HOST_SESSION_OBSERVATION_OFFSET % align_of::<AtomicU64>() == 0
        && DVM_HOST_SESSION_OBSERVATION_OFFSET >= DvmInputRingHeader::encoded_len()
        && DVM_HOST_SESSION_OBSERVATION_OFFSET + size_of::<AtomicU64>() <= DVM_INPUT_RING_HEADER_BYTES as usize
        && DVM_INPUT_RING_FLAGS_OFFSET % align_of::<AtomicU32>() == 0
        && DVM_INPUT_RING_PRODUCER_OFFSET % align_of::<AtomicU64>() == 0
        && DVM_INPUT_RING_CONSUMER_OFFSET % align_of::<AtomicU64>() == 0
        && DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET % align_of::<AtomicU64>() == 0
        && DVM_INPUT_RING_FLAGS_OFFSET + size_of::<AtomicU32>() <= DVM_INPUT_RING_PRODUCER_OFFSET
        && DVM_INPUT_RING_PRODUCER_OFFSET + size_of::<AtomicU64>() <= DVM_INPUT_RING_CONSUMER_OFFSET
        && DVM_INPUT_RING_CONSUMER_OFFSET + size_of::<AtomicU64>()
            <= DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET
        && DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET + size_of::<AtomicU64>()
            <= DvmInputRingHeader::encoded_len()
        && size_of::<AtomicU32>() == size_of::<u32>()
        && size_of::<AtomicU64>() == size_of::<u64>()
}

const _: () = assert!(input_ring_atomic_control_layout_is_valid());

const fn shared_control_load_order() -> Ordering {
    // ORDERING: the single named load order for shared input-ring control words:
    // Acquire pairs with the Release stores RustOS makes to flags, consumer cursor
    // and wake generation, so data published before them is visible after the load.
    Ordering::Acquire
}

const fn shared_control_publish_order() -> Ordering {
    // ORDERING: the single named publish order for the producer cursor: Release makes
    // the volatile slot bytes written before it visible to RustOS's Acquire load.
    Ordering::Release
}
// Every live hostd process allocates a relay epoch once. The fixed input ring
// carries that epoch plus a per-epoch frame sequence, so time/PID derived
// values are not sufficient: two rapid reconnects can collide. Stop before
// wrapping rather than silently reusing an authenticated epoch.
static NEXT_INPUT_EPOCH: AtomicU32 = AtomicU32::new(1);
const INPUT_RELAY_MAX_KEYS_PER_SECOND: u32 = INPUT_RELAY_MAX_FRAMES_PER_SECOND;
const CONTROL_AUTHENTICATION: &str = "dvm-agent-hmac-sha256-v1";
const CONTROL_PROOF_CONTEXT: &[u8] = b"rustos-dvm-control-hmac-v1\0";
const CONTROL_SECRET_BYTES: usize = 32;

const VMADDR_CID_ANY: u32 = u32::MAX;
const AF_VSOCK: libc::c_int = 40;



mod control_contract;
mod evidence;
mod listener;
mod policy;
mod release_auth;
mod topology;
mod vfio_lease;
mod vfio_ops;
mod wire;

pub use control_contract::{ControlContract, ControlSecret, LaunchPlan};
use control_contract::SockaddrVm;
pub use evidence::{DvmBlockEvidence, DvmDisplayEvidence, DvmDriverInventory, ProbeResult};
use evidence::{
    new_input_epoch, parse_block_evidence, parse_display_evidence,
    parse_driver_inventory_state, parse_linux_evdev_input_event, parse_ready_inventory_state,
    send_input_cleanup, valid_evdev_endpoint, LinuxEvdevInputEvent,
};
#[cfg(test)]
use evidence::{allocate_input_epoch, LinuxEvdevKeyEvent};
pub use listener::{HostControlListener, InputRelayResult};
#[cfg(test)]
use listener::InputRelayRate;
use listener::{authenticate_control_connection, relay_authenticated_connection};
pub use policy::{
    DeviceClass, DeviceTransport, DriverDomainFleetPolicy, DriverDomainPolicy,
    PhysicalDisplayPolicy, PhysicalStoragePolicy,
};
pub use release_auth::{ReleaseAuthorization, ValidatedLease, VfioReleaseBinding};
pub use topology::{
    validate_host_display_assignment, validate_physical_display_assignment,
    validate_physical_display_identity, validate_physical_storage_assignment,
    validate_physical_storage_identity, validate_reset_scope_assignment,
    validate_vfio_bind_dma_quiescence, IommuTopology,
};
use topology::{
    discover_parent_bus_reset_scope, parse_reset_scope, validate_reset_scope_members, ResetScope,
};
pub use vfio_lease::{FileLeaseStore, StorageLeaseBinding, VfioLeaseRecord, VfioLeaseState};
pub use vfio_ops::{
    acquire_vfio_lease, inspect_vfio_lease, inspect_vfio_lease_preflight, reset_vfio_group,
    restore_vfio_lease, SysfsVfioOps, VfioOps,
};
use vfio_ops::{replace_private, sync_directory, write_new_private};
use wire::{
    authenticate_control_peer, configure_socket_timeout, encode_hex, has_exact_fields, hex_value,
    launch_plan_value, parse_fleet_member_pci_bdfs, parse_launch_plan_values,
    parse_message, parse_pci_bdf_list, parse_sha256, read_message, read_setup_message,
    remaining_setup, request, required, required_value, validate_domain_id, validate_driver_name,
    validate_hello, validate_pci_bdf, welcome_message, write_setup_message, Message,
};
#[cfg(test)]
use wire::{control_proof, hmac_sha256, socket_timeval};

/// Destination controlled by L0 for sanitized DVM input frames.
pub trait RustosInputSink {
    /// Wait until RustOS has validated the exact shared ring and armed its one
    /// MSI-X receiver. This is boot admission, never a data-plane poll.
    fn wait_for_receiver_ready(&mut self, deadline: Instant) -> Result<()>;

    fn send_input_frame(&mut self, frame: &RustosInputFrame) -> Result<()>;

    /// Publish the session-start frame within the original setup deadline.
    fn send_setup_frame(&mut self, frame: &RustosInputFrame, deadline: Option<Instant>) -> Result<()>;

    /// Cleanup frames have reserved L0 queue capacity, so a DVM cannot fill
    /// normal traffic capacity and suppress its own releases/session end.
    fn send_input_cleanup_frame(&mut self, frame: &RustosInputFrame) -> Result<()> {
        self.send_input_frame(frame)
    }

    /// Expire out-of-band visibility even if no ordered cleanup frame fits.
    /// True means this session's start crossed the producer commit.
    fn close_host_session_observation(&mut self, _epoch: u32) -> bool { false }

    /// Flush every L0-admitted frame before reporting a terminal relay result.
    fn finish_input_relay(&mut self) -> Result<()> {
        Ok(())
    }
}

/// Host producer for the one-way fixed ivshmem input ring. It maps the
/// launch-owned backing file itself, commits a complete validated L0 frame,
/// then signals RustOS's one MSI-X eventfd once per consumer wake generation.
/// If that edge is lost while the generation remains armed, every two further
/// outstanding commits issue one bounded recovery kick.
/// The generation is sampled only after the producer cursor is committed:
/// sampling it before commit races inputd's check-arm-recheck window and can
/// strand a nonempty ring. This batches records while inputd is runnable
/// without weakening the exact lost-wake contract. No serial queue, QMP path,
/// guest-selected descriptor, or data-plane retry is retained.
pub struct InputRingSink {
    producer: IvshmemInputProducer,
    mapped: *mut u8,
    mapped_len: usize,
    generation: u64,
    producer_cursor: u64,
    observed_session: Option<DvmHostSessionObservation>,
    notified_wake_generation: u64,
    notified_producer_cursor: u64,
}

unsafe impl Send for InputRingSink {}

impl InputRingSink {
    pub fn connect(doorbell: &Path, backing: &Path, timeout: Duration) -> Result<Self> {
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(backing)
            .with_context(|| format!("open input-ring backing {}", backing.display()))?;
        let mapped_len = usize::try_from(file.metadata().context("stat input-ring backing")?.len())
            .context("input-ring backing length does not fit usize")?;
        if mapped_len != DVM_INPUT_RING_APERTURE_BYTES as usize {
            bail!("input-ring backing has unexpected length {mapped_len}");
        }
        // SAFETY: `file` is an open read/write descriptor whose length was just checked to
        // equal the fixed aperture; the null hint with offset 0 asks the kernel to pick
        // a fresh mapping of exactly that length. The kernel keeps its own reference,
        // so the mapping outlives `file`; failure is checked right below.
        let mapped = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                mapped_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        }
        .cast::<u8>();
        if mapped == libc::MAP_FAILED.cast::<u8>() {
            return Err(std::io::Error::last_os_error()).context("map input-ring backing");
        }
        if !shared_control_words_are_aligned(mapped) {
            // SAFETY: `mapped`/`mapped_len` are exactly the mapping created above and no
            // reference into it exists yet; it is unmapped once on this error path.
            unsafe { libc::munmap(mapped.cast::<libc::c_void>(), mapped_len) };
            bail!("input-ring backing does not align atomic control words");
        }
        let header = read_input_ring_header(mapped)?;
        if header.region_bytes != DVM_INPUT_RING_APERTURE_BYTES {
            // SAFETY: `mapped`/`mapped_len` are exactly the mapping created above; the header
            // view taken from it was a by-value copy, so nothing borrows the mapping.
            unsafe { libc::munmap(mapped.cast::<libc::c_void>(), mapped_len) };
            bail!("input-ring backing did not contain the required fixed header");
        }
        let producer = match IvshmemInputProducer::connect(doorbell, timeout) {
            Ok(producer) => producer,
            Err(error) => {
                // SAFETY: exact mapping created above, unmapped once on the producer connect
                // error path; no sink exists yet whose Drop would unmap it again.
                unsafe { libc::munmap(mapped.cast::<libc::c_void>(), mapped_len) };
                return Err(error);
            }
        };
        Ok(Self {
            producer,
            mapped,
            mapped_len,
            generation: header.generation,
            producer_cursor: header.producer,
            observed_session: DvmHostSessionObservation::decode(load_shared_u64(
                mapped, DVM_HOST_SESSION_OBSERVATION_OFFSET,
            )),
            notified_wake_generation: header.consumer_wake_generation,
            notified_producer_cursor: header.producer,
        })
    }

    fn header(&self) -> Result<DvmInputRingHeader> {
        read_input_ring_header(self.mapped)
    }

    fn publish_host_session(&mut self, next: DvmHostSessionObservation) {
        // Release: publish the typed observation only from the L0 relay. An
        // observer still needs independent, exact packet-fence custody.
        store_shared_u64(self.mapped, DVM_HOST_SESSION_OBSERVATION_OFFSET, next.encode());
        self.observed_session = Some(next);
    }

    fn write_frame(&mut self, frame: &RustosInputFrame, cleanup: bool, parent: Option<Instant>) -> Result<()> {
        let transition = frame.host_session_observation();
        if let Some(next) = transition {
            if !next.follows(self.observed_session) {
                bail!("session boundary does not follow L0's exact prior observation");
            }
            if matches!(next, DvmHostSessionObservation::Closed(_)) {
                // Withdrawal must be visible even when the consumer cannot
                // make space for an ordered SESSION_END record.
                self.publish_host_session(next);
            }
        }
        let deadline = Instant::now()
            .checked_add(INPUT_RING_CREDIT_TIMEOUT)
            .ok_or_else(|| anyhow!("input-ring credit deadline overflow"))?;
        let deadline = parent.map_or(deadline, |end| end.min(deadline));
        let header = loop {
            if Instant::now() >= deadline { bail!("fixed input-ring credit deadline expired"); }
            let header = self.header()?;
            if header.generation != self.generation || header.producer != self.producer_cursor {
                bail!("input-ring producer lifecycle changed while L0 relay was live");
            }
            let required_ready =
                DVM_INPUT_RING_FLAG_RUSTOS_READY | DVM_INPUT_RING_FLAG_POLICY_CONSUMER_READY;
            if header.flags & required_ready != required_ready {
                bail!("RustOS revoked input-ring transport or policy-consumer readiness");
            }
            let outstanding = header.producer.saturating_sub(header.consumer);
            let cleanup_reserve = u64::from(LINUX_EVDEV_KEY_MAX) + 2;
            let normal_limit = u64::from(DVM_INPUT_RING_SLOT_COUNT).saturating_sub(cleanup_reserve);
            let limit = if cleanup {
                u64::from(DVM_INPUT_RING_SLOT_COUNT)
            } else {
                normal_limit
            };
            if outstanding < limit {
                break header;
            }
            if Instant::now() >= deadline {
                bail!(
                    "fixed input-ring credit timeout outstanding={outstanding} limit={limit} cleanup={cleanup} timeout_ms={}",
                    INPUT_RING_CREDIT_TIMEOUT.as_millis()
                );
            }
            if !self.producer.wait_for_rustos(deadline)? {
                bail!("fixed input-ring credit deadline expired");
            }
        };
        let offset = usize::try_from(DvmInputRingHeader::record_offset(header.producer))
            .context("input-ring record offset does not fit usize")?;
        let end = offset
            .checked_add(DVM_INPUT_RING_RECORD_BYTES)
            .filter(|end| *end <= self.mapped_len)
            .ok_or_else(|| anyhow!("input-ring record is outside launch-owned aperture"))?;
        let frame_bytes = frame.as_bytes();
        // `offset` is 32-byte aligned (4096 + slot * 32) and `connect` verified
        // 8-byte alignment of `self.mapped`, so four aligned u64 volatile stores
        // write the 32-byte frame without 32 byte-by-byte volatile accesses.
        let slot_words = unsafe { self.mapped.add(offset).cast::<u64>() };
        for (word_index, chunk) in frame_bytes.chunks_exact(8).enumerate() {
            let word_bytes: [u8; 8] = chunk
                .try_into()
                .map_err(|_| anyhow!("input-ring frame chunk is not 8 bytes"))?;
            let word = u64::from_ne_bytes(word_bytes);
            // SAFETY: `offset + word_index * 8 < end <= mapped_len` was checked above,
            // `slot_words.add(word_index)` is 8-byte aligned, this slot is below the
            // credit limit (not yet visible to the consumer), and `&mut self` is the
            // only producer.
            unsafe { slot_words.add(word_index).write_volatile(word) };
        }
        debug_assert_eq!(end - offset, RUSTOS_INPUT_FRAME_BYTES);
        let next = header
            .producer
            .checked_add(1)
            .ok_or_else(|| anyhow!("input-ring producer wrapped"))?;
        // ORDERING: Release publishes the complete volatile payload before
        // RustOS acquires this producer cursor and reads the fixed slot.
        if let Some(observation @ DvmHostSessionObservation::Active(_)) = transition {
            self.publish_host_session(observation);
        }
        store_shared_u64(self.mapped, DVM_INPUT_RING_PRODUCER_OFFSET, next);
        self.producer_cursor = next;
        // The cursor store above and the wake-generation load below form the
        // producer half of a store-buffering (Dekker) handshake with inputd's
        // arm-store / cursor-reload. Release/Acquire do not forbid the
        // store->load reorder on x86, so without a full fence both sides can
        // miss each other and strand a nonempty ring with no doorbell.
        // ORDERING: SeqCst fence between the cursor store and generation load.
        std::sync::atomic::fence(Ordering::SeqCst);
        // Sample the consumer-owned generation only after the release-ordered
        // producer cursor is visible. If inputd armed before this commit, L0
        // observes the new generation and rings. If it armed after an earlier
        // sample, inputd's post-arm cursor recheck observes this commit.
        // ORDERING: Acquire observes the waiter registration published before
        // RustOS increments its consumer wake generation.
        let wake_generation =
            load_shared_u64(self.mapped, DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET);
        const INPUT_RING_RECOVERY_KICK_RECORDS: u64 = 2;
        let recovery_kick = next.saturating_sub(header.consumer)
            >= INPUT_RING_RECOVERY_KICK_RECORDS
            && next.saturating_sub(self.notified_producer_cursor)
                >= INPUT_RING_RECOVERY_KICK_RECORDS;
        if wake_generation != self.notified_wake_generation || recovery_kick {
            self.producer.notify_rustos()?;
            self.notified_wake_generation = wake_generation;
            self.notified_producer_cursor = next;
        }
        Ok(())
    }
}

impl Drop for InputRingSink {
    fn drop(&mut self) {
        if !self.mapped.is_null() {
            if let Some(DvmHostSessionObservation::Active(epoch)) = self.observed_session {
                self.publish_host_session(DvmHostSessionObservation::Closed(epoch));
            }
            // SAFETY: `mapped` is non-null and, with `mapped_len`, is the mapping created in
            // `connect`; Drop runs once and no borrow of the mapping outlives `self`.
            unsafe { libc::munmap(self.mapped.cast::<libc::c_void>(), self.mapped_len) };
        }
    }
}

/// The two-step RustOS admission of the fixed input ring, observed from L0.
///
/// RustOS arms the MSI-X vector (`RUSTOS_READY`) when the aperture is
/// installed, and admits production only once `inputd`'s ingestion worker is a
/// live consumer (`POLICY_CONSUMER_READY`). Either half can be missing for a
/// different reason (the kernel has not installed the aperture; `inputd` has not
/// started, is still retrying the broker, or exited and withdrew its lease), so a
/// timeout must say *which* half was missing and whether the policy consumer
/// was ever seen, not just that "something" was not armed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputArmPhase {
    /// The transport flag is absent, or the header belongs to another
    /// generation than the one this relay mapped.
    AwaitingTransport,
    AwaitingPolicyConsumer,
    Armed,
}

#[derive(Debug, Default)]
pub struct InputArmWatch {
    policy_seen: bool,
    policy_losses: u32,
}

impl InputArmWatch {
    pub fn observe(
        &mut self,
        header: &DvmInputRingHeader,
        expected_generation: u64,
    ) -> InputArmPhase {
        let current = header.generation == expected_generation;
        let transport = current && header.flags & DVM_INPUT_RING_FLAG_RUSTOS_READY != 0;
        let policy = transport && header.flags & DVM_INPUT_RING_FLAG_POLICY_CONSUMER_READY != 0;
        if self.policy_seen && !policy {
            // The consumer was admitted and then withdrawn: inputd exited or was
            // torn down. Distinct from never having started.
            self.policy_losses = self.policy_losses.saturating_add(1);
        }
        self.policy_seen = policy;
        match (transport, policy) {
            (true, true) => InputArmPhase::Armed,
            (true, false) => InputArmPhase::AwaitingPolicyConsumer,
            _ => InputArmPhase::AwaitingTransport,
        }
    }

    /// The failure record for a deadline that passed in `phase`.
    pub fn failure(
        &self,
        phase: InputArmPhase,
        header: &DvmInputRingHeader,
        expected_generation: u64,
        waited: Duration,
    ) -> String {
        let missing = match phase {
            InputArmPhase::AwaitingTransport => "the fixed input-ring vector (RUSTOS_READY)",
            InputArmPhase::AwaitingPolicyConsumer => "a live inputd policy consumer",
            InputArmPhase::Armed => "nothing",
        };
        format!(
            "RustOS did not arm the fixed input ring: missing {missing}; state={phase:?} \
             policy_consumer_losses={} generation={}/{expected_generation} flags={:#x} \
             producer={} consumer={} waited_ms={}",
            self.policy_losses,
            header.generation,
            header.flags,
            header.producer,
            header.consumer,
            waited.as_millis()
        )
    }
}

impl RustosInputSink for InputRingSink {
    fn wait_for_receiver_ready(&mut self, deadline: Instant) -> Result<()> {
        let started = Instant::now();
        let mut watch = InputArmWatch::default();
        // A broker handshake only queues QEMU's peer announcement; it does not
        // prove QEMU has installed peer 1. Probe until a reverse edge proves it.
        // Recovery is confined to setup and to the caller's original deadline.
        let mut peer_proven = false;
        loop {
            let header = self.header()?;
            let phase = watch.observe(&header, self.generation);
            if Instant::now() >= deadline {
                bail!("{}; reverse_peer_proven={peer_proven}",
                    watch.failure(phase, &header, self.generation, started.elapsed()));
            }
            if peer_proven && phase == InputArmPhase::Armed {
                return Ok(());
            }
            let wait_until = if peer_proven {
                deadline
            } else {
                self.producer.notify_rustos()?;
                deadline.min(Instant::now() + Duration::from_millis(10))
            };
            if self.producer.wait_for_rustos(wait_until)? {
                peer_proven = true;
            }
        }
    }

    fn send_input_frame(&mut self, frame: &RustosInputFrame) -> Result<()> {
        self.write_frame(frame, false, None)
    }

    fn send_setup_frame(&mut self, frame: &RustosInputFrame, deadline: Option<Instant>) -> Result<()> {
        self.write_frame(frame, false, deadline)
    }

    fn send_input_cleanup_frame(&mut self, frame: &RustosInputFrame) -> Result<()> {
        self.write_frame(frame, true, None)
    }

    fn close_host_session_observation(&mut self, epoch: u32) -> bool {
        if self.observed_session != Some(DvmHostSessionObservation::Active(epoch)) {
            return false;
        }
        self.publish_host_session(DvmHostSessionObservation::Closed(epoch));
        true
    }
}

fn read_input_ring_header(mapped: *const u8) -> Result<DvmInputRingHeader> {
    let mut bytes = [0_u8; DvmInputRingHeader::encoded_len()];
    copy_immutable_input_header_bytes(mapped, &mut bytes);
    write_control_words_to_input_header_bytes(mapped, &mut bytes);
    DvmInputRingHeader::decode(&bytes).ok_or_else(|| anyhow!("invalid fixed input-ring header"))
}

fn shared_control_words_are_aligned(base: *const u8) -> bool {
    let base = base as usize;
    base != 0
        && base
            .checked_add(DVM_HOST_SESSION_OBSERVATION_OFFSET)
            .is_some_and(|address| address % align_of::<AtomicU64>() == 0)
        && base
            .checked_add(DVM_INPUT_RING_FLAGS_OFFSET)
            .is_some_and(|address| address % align_of::<AtomicU32>() == 0)
        && base
            .checked_add(DVM_INPUT_RING_PRODUCER_OFFSET)
            .is_some_and(|address| address % align_of::<AtomicU64>() == 0)
        && base
            .checked_add(DVM_INPUT_RING_CONSUMER_OFFSET)
            .is_some_and(|address| address % align_of::<AtomicU64>() == 0)
        && base
            .checked_add(DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET)
            .is_some_and(|address| address % align_of::<AtomicU64>() == 0)
}

fn load_shared_flags(base: *const u8) -> u32 {
    debug_assert!(shared_control_words_are_aligned(base));
    // SAFETY: `connect` rejects unaligned mappings and this fixed offset has
    // atomic alignment. The temporary reference names only the shared atomic
    // word; no concurrent access uses a non-atomic reference to that word.
    let word = unsafe {
        AtomicU32::from_ptr(
            base.cast_mut()
                .add(DVM_INPUT_RING_FLAGS_OFFSET)
                .cast::<u32>(),
        )
    };
    u32::from_le(word.load(shared_control_load_order()))
}

fn load_shared_u64(base: *const u8, offset: usize) -> u64 {
    debug_assert!(shared_control_words_are_aligned(base));
    // SAFETY: `connect` rejects unaligned mappings and every caller supplies a
    // fixed u64 control offset. The temporary reference is atomic-only.
    let word = unsafe { AtomicU64::from_ptr(base.cast_mut().add(offset).cast::<u64>()) };
    u64::from_le(word.load(shared_control_load_order()))
}

fn store_shared_u64(base: *mut u8, offset: usize, value: u64) {
    debug_assert!(shared_control_words_are_aligned(base));
    // SAFETY: `connect` rejects unaligned mappings and every caller supplies a
    // fixed u64 control offset. The temporary reference is atomic-only.
    let word = unsafe { AtomicU64::from_ptr(base.add(offset).cast::<u64>()) };
    word.store(value.to_le(), shared_control_publish_order());
}

fn copy_immutable_input_header_bytes(mapped: *const u8, bytes: &mut [u8]) {
    for range in [
        0..DVM_INPUT_RING_FLAGS_OFFSET,
        DVM_INPUT_RING_FLAGS_OFFSET + size_of::<u32>()..DVM_INPUT_RING_PRODUCER_OFFSET,
        DVM_INPUT_RING_PRODUCER_OFFSET + size_of::<u64>()..DVM_INPUT_RING_CONSUMER_OFFSET,
        DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET + size_of::<u64>()..bytes.len(),
    ] {
        for index in range {
            // SAFETY: the fixed mapped aperture contains the encoded header;
            // these ranges exclude all concurrently mutable control words.
            bytes[index] = unsafe { mapped.add(index).read_volatile() };
        }
    }
}

fn write_control_words_to_input_header_bytes(mapped: *const u8, bytes: &mut [u8]) {
    let flags = load_shared_flags(mapped);
    // ORDERING: acquire consumer before producer so a consumer advance cannot
    // make a valid ring snapshot appear as an impossible producer underflow.
    let consumer = load_shared_u64(mapped, DVM_INPUT_RING_CONSUMER_OFFSET);
    let producer = load_shared_u64(mapped, DVM_INPUT_RING_PRODUCER_OFFSET);
    let wake_generation = load_shared_u64(mapped, DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET);
    bytes[DVM_INPUT_RING_FLAGS_OFFSET..DVM_INPUT_RING_FLAGS_OFFSET + size_of::<u32>()]
        .copy_from_slice(&flags.to_le_bytes());
    bytes[DVM_INPUT_RING_PRODUCER_OFFSET..DVM_INPUT_RING_PRODUCER_OFFSET + size_of::<u64>()]
        .copy_from_slice(&producer.to_le_bytes());
    bytes[DVM_INPUT_RING_CONSUMER_OFFSET..DVM_INPUT_RING_CONSUMER_OFFSET + size_of::<u64>()]
        .copy_from_slice(&consumer.to_le_bytes());
    bytes[DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET
        ..DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET + size_of::<u64>()]
        .copy_from_slice(&wake_generation.to_le_bytes());
}


mod cloud_hypervisor_control;
pub use cloud_hypervisor_control::CloudHypervisorControlListener;
use driver_domain_protocol::{DVM_HOST_SESSION_OBSERVATION_OFFSET, DvmHostSessionObservation};


#[cfg(test)]
mod tests;

#[cfg(test)]
mod input_arm_tests {
    use crate::{
        DvmInputRingHeader, InputArmPhase, InputArmWatch, DVM_INPUT_RING_APERTURE_BYTES,
        DVM_INPUT_RING_FLAG_POLICY_CONSUMER_READY, DVM_INPUT_RING_FLAG_RUSTOS_READY,
    };
    use driver_domain_protocol::DVM_INPUT_RING_FLAG_READY;
    use std::time::Duration;

    fn arm_header(generation: u64, flags: u32) -> DvmInputRingHeader {
        let mut header = DvmInputRingHeader::new(DVM_INPUT_RING_APERTURE_BYTES, generation);
        header.flags = DVM_INPUT_RING_FLAG_READY | flags;
        header
    }

    #[test]
    fn input_arm_needs_both_the_transport_and_a_live_policy_consumer() {
        let mut watch = InputArmWatch::default();
        assert_eq!(
            watch.observe(&arm_header(3, 0), 3),
            InputArmPhase::AwaitingTransport
        );
        assert_eq!(
            watch.observe(&arm_header(3, DVM_INPUT_RING_FLAG_RUSTOS_READY), 3),
            InputArmPhase::AwaitingPolicyConsumer
        );
        let both = DVM_INPUT_RING_FLAG_RUSTOS_READY | DVM_INPUT_RING_FLAG_POLICY_CONSUMER_READY;
        assert_eq!(
            watch.observe(&arm_header(3, both), 3),
            InputArmPhase::Armed
        );
    }

    #[test]
    fn input_arm_ignores_flags_from_another_generation() {
        let mut watch = InputArmWatch::default();
        let both = DVM_INPUT_RING_FLAG_RUSTOS_READY | DVM_INPUT_RING_FLAG_POLICY_CONSUMER_READY;
        assert_eq!(
            watch.observe(&arm_header(2, both), 3),
            InputArmPhase::AwaitingTransport,
            "a previous ring incarnation must not arm this relay"
        );
    }

    #[test]
    fn input_arm_failure_names_the_missing_half_and_a_lost_consumer() {
        let mut watch = InputArmWatch::default();
        let both = DVM_INPUT_RING_FLAG_RUSTOS_READY | DVM_INPUT_RING_FLAG_POLICY_CONSUMER_READY;
        watch.observe(&arm_header(1, both), 1);
        // inputd exits: the kernel clears the policy bit but keeps the transport.
        let withdrawn = arm_header(1, DVM_INPUT_RING_FLAG_RUSTOS_READY);
        let phase = watch.observe(&withdrawn, 1);
        assert_eq!(phase, InputArmPhase::AwaitingPolicyConsumer);
        let report = watch.failure(phase, &withdrawn, 1, Duration::from_millis(30_000));
        assert!(report.contains("missing a live inputd policy consumer"), "{report}");
        assert!(report.contains("policy_consumer_losses=1"), "{report}");
        assert!(report.contains("flags=0x3"), "{report}");
        assert!(report.contains("waited_ms=30000"), "{report}");

        let mut never = InputArmWatch::default();
        let header = arm_header(1, 0);
        let phase = never.observe(&header, 1);
        let report = never.failure(phase, &header, 1, Duration::from_millis(5));
        assert!(
            report.contains("missing the fixed input-ring vector"),
            "{report}"
        );
        assert!(report.contains("policy_consumer_losses=0"), "{report}");
    }
}

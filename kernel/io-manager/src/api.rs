//! Public ring0 device and bootstrap-I/O substrate API.
//!
//! - **Owner:** `kernel-io-manager`; services reach privileged mechanism only
//!   through capability-gated Compat brokers.
//! - **Boundary:** Exports preserve exact aperture, consumer, generation,
//!   range, and bootstrap allowlist admission.
//! - **Lifecycle:** APIs expose install/publish, bounded operation,
//!   revoke/withdraw, and reclaim without hidden provider selection.
//! - **Concurrency:** IRQ leaves are lock-free or bounded wake-only callbacks;
//!   policy work remains in schedulable service context.
//! - **Failure:** Missing provider, capacity, stale generation, and malformed
//!   transport return exact terminal errors.
//! - **Forbidden:** No physical disk descriptor, AHCI/NVMe policy, native
//!   input/network fallback, raw shared-memory export, or cross-crate private
//!   reach-through.
//! - **Evidence:** `input-delivery-lifecycle`, DVM ingress flows, and
//!   `bootstrap-content-admission`.
pub use crate::storage::boot_volume::{BootstrapImageError, EarlySystemCatalog};
pub type ConsoleSessionHandle = crate::io::session::ConsoleSessionHandle;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootstrapPhase {
    EarlyBootstrap,
    CoreHostsLaunching,
    KernelVfsReady,
    UserspaceReady,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VfsError {
    InvalidArgument,
    NotFound,
    Unsupported,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DvmBlockTransportInfo {
    pub generation: u64,
    /// Disks behind the transport, disk 0 included; the other fields describe
    /// the disk the query named.
    pub disk_count: u32,
    pub capacity_sectors: u64,
    pub logical_block_size: u32,
    pub physical_block_size: u32,
    pub features: u64,
    pub read_only: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DvmBlockTicket {
    pub generation: u64,
    pub request_id: u64,
    pub data_slot: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DvmBlockPoll {
    Pending,
    Completed(usize),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DvmBlockError {
    Unavailable,
    Busy,
    Invalid,
    Protocol,
    Revoked,
    DeviceFault,
    Unsupported,
    Cancelled,
}

fn map_bootstrap_phase(phase: crate::storage::boot_volume::BootstrapPhase) -> BootstrapPhase {
    match phase {
        crate::storage::boot_volume::BootstrapPhase::EarlyBootstrap => {
            BootstrapPhase::EarlyBootstrap
        }
        crate::storage::boot_volume::BootstrapPhase::CoreHostsLaunching => {
            BootstrapPhase::CoreHostsLaunching
        }
        crate::storage::boot_volume::BootstrapPhase::KernelVfsReady => {
            BootstrapPhase::KernelVfsReady
        }
        crate::storage::boot_volume::BootstrapPhase::UserspaceReady => {
            BootstrapPhase::UserspaceReady
        }
    }
}

pub mod block {
    use super::{DvmBlockError, DvmBlockPoll, DvmBlockTicket, DvmBlockTransportInfo};

    pub fn read_bootstrap_file_range(
        path: &str,
        offset: u64,
        out: &mut [u8],
    ) -> Result<Option<usize>, crate::storage::boot_volume::BootstrapImageError> {
        crate::storage::boot_volume::read_file_range(path, offset, out)
    }

    pub fn bootstrap_file_len(
        path: &str,
    ) -> Result<u64, crate::storage::boot_volume::BootstrapImageError> {
        crate::storage::boot_volume::file_len(path)
    }

    pub fn early_system_catalog(
    ) -> Result<Option<alloc::sync::Arc<crate::storage::boot_volume::EarlySystemCatalog>>, crate::storage::boot_volume::BootstrapImageError> {
        crate::storage::boot_volume::bootstrap_catalog()
    }

    pub fn early_system_object_id(path: &str) -> u64 {
        crate::storage::boot_volume::early_system_object_id(path)
    }

    /// Test only an already-installed signed transport epoch. This is not a
    /// probe or recovery operation; a cache miss must use the normal I/O path.
    pub fn dvm_generation_is_live(expected: u64) -> bool {
        crate::io::dvm_block::generation_is_live(expected)
    }

    pub fn dvm_info(disk: u32) -> Result<DvmBlockTransportInfo, DvmBlockError> {
        crate::io::dvm_block::info(disk)
            .map(|info| DvmBlockTransportInfo {
                generation: info.generation,
                disk_count: info.disk_count,
                capacity_sectors: info.capacity_sectors,
                logical_block_size: info.logical_block_size,
                physical_block_size: info.physical_block_size,
                features: info.features,
                read_only: info.read_only,
            })
            .map_err(map_dvm_error)
    }

    /// Submit only to the exact admitted epoch, checked under the transport lock.
    pub fn submit_dvm_read(
        disk: u32,
        expected_generation: u64,
        sector: u64,
        data_len: u32,
    ) -> Result<DvmBlockTicket, DvmBlockError> {
        crate::io::dvm_block::submit_read(disk, expected_generation, sector, data_len)
            .map(map_dvm_ticket)
            .map_err(map_dvm_error)
    }

    pub fn submit_dvm_write(
        disk: u32,
        expected_generation: u64,
        sector: u64,
        data: &[u8],
        fua: bool,
    ) -> Result<DvmBlockTicket, DvmBlockError> {
        crate::io::dvm_block::submit_write(disk, expected_generation, sector, data, fua)
            .map(map_dvm_ticket)
            .map_err(map_dvm_error)
    }

    pub fn submit_dvm_write_with<E>(
        disk: u32,
        expected_generation: u64,
        sector: u64,
        data_len: usize,
        fua: bool,
        fill: impl FnOnce(&mut [u8]) -> Result<(), E>,
    ) -> Result<Result<DvmBlockTicket, DvmBlockError>, E> {
        crate::io::dvm_block::submit_write_with(disk, expected_generation, sector, data_len, fua, fill)
            .map(|result| result.map(map_dvm_ticket).map_err(map_dvm_error))
    }

    pub fn collect_dvm_with<E>(
        ticket: DvmBlockTicket,
        expected_len: usize,
        consume: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<Result<DvmBlockPoll, DvmBlockError>, E> {
        crate::io::dvm_block::collect_with(unmap_dvm_ticket(ticket), expected_len, consume).map(
            |result| {
                result
                    .map(|poll| match poll {
                        crate::io::dvm_block::DvmBlockPoll::Pending => DvmBlockPoll::Pending,
                        crate::io::dvm_block::DvmBlockPoll::Completed(bytes) => {
                            DvmBlockPoll::Completed(bytes)
                        }
                    })
                    .map_err(map_dvm_error)
            },
        )
    }

    pub fn submit_dvm_flush(disk: u32, expected_generation: u64) -> Result<DvmBlockTicket, DvmBlockError> {
        crate::io::dvm_block::submit_flush(disk, expected_generation)
            .map(map_dvm_ticket)
            .map_err(map_dvm_error)
    }

    pub fn poll_dvm_ready(
        ticket: DvmBlockTicket,
        expected_len: usize,
    ) -> Result<DvmBlockPoll, DvmBlockError> {
        crate::io::dvm_block::poll_ready(unmap_dvm_ticket(ticket), expected_len)
            .map(|poll| match poll {
                crate::io::dvm_block::DvmBlockPoll::Pending => DvmBlockPoll::Pending,
                crate::io::dvm_block::DvmBlockPoll::Completed(bytes) => {
                    DvmBlockPoll::Completed(bytes)
                }
            })
            .map_err(map_dvm_error)
    }

    pub fn poll_dvm(ticket: DvmBlockTicket, out: &mut [u8]) -> Result<DvmBlockPoll, DvmBlockError> {
        crate::io::dvm_block::poll(unmap_dvm_ticket(ticket), out)
            .map(|poll| match poll {
                crate::io::dvm_block::DvmBlockPoll::Pending => DvmBlockPoll::Pending,
                crate::io::dvm_block::DvmBlockPoll::Completed(bytes) => {
                    DvmBlockPoll::Completed(bytes)
                }
            })
            .map_err(map_dvm_error)
    }

    pub fn cancel_dvm(ticket: DvmBlockTicket) -> Result<(), DvmBlockError> {
        crate::io::dvm_block::cancel(unmap_dvm_ticket(ticket)).map_err(map_dvm_error)
    }

    pub fn finish_dvm(ticket: DvmBlockTicket) -> Result<(), DvmBlockError> {
        crate::io::dvm_block::finish(unmap_dvm_ticket(ticket)).map_err(map_dvm_error)
    }

    pub fn dvm_newer_read_pending(generation: u64, last: u64) -> bool {
        crate::io::dvm_block::newer_read_pending(generation, last)
    }

    pub fn dvm_ticket_pending(ticket: DvmBlockTicket) -> Result<bool, DvmBlockError> {
        crate::io::dvm_block::ticket_pending(unmap_dvm_ticket(ticket)).map_err(map_dvm_error)
    }

    pub fn dvm_readiness_changed(expected: u64) -> Result<bool, DvmBlockError> {
        crate::io::dvm_block::readiness_changed(expected).map_err(map_dvm_error)
    }

    pub fn dvm_completion_or_fault_pending() -> bool {
        crate::io::dvm_block::completion_or_fault_pending()
    }

    pub fn arm_dvm_waiter(task_id: u64) -> bool {
        crate::io::dvm_block::arm_waiter(task_id)
    }

    pub fn disarm_dvm_waiter(task_id: u64) -> bool {
        crate::io::dvm_block::disarm_waiter(task_id)
    }

    pub struct DvmCmpSleepGuard {
        _guard: crate::io::dvm_block::CmpSleepGuard,
    }

    pub fn arm_dvm_cmp_sleep() -> DvmCmpSleepGuard {
        DvmCmpSleepGuard {
            _guard: crate::io::dvm_block::arm_cmp_sleep(),
        }
    }

    pub fn dvm_completion_producer_hint() -> Option<u64> {
        crate::io::dvm_block::completion_producer_hint()
    }

    pub fn dvm_poll_budget_ns() -> u64 {
        crate::io::dvm_block::poll_budget_ns()
    }

    pub fn record_dvm_poll_hit(elapsed_ns: u64) {
        crate::io::dvm_block::record_poll_hit(elapsed_ns);
    }

    pub fn record_dvm_poll_miss() {
        crate::io::dvm_block::record_poll_miss();
    }

    fn map_dvm_ticket(ticket: crate::io::dvm_block::DvmBlockTicket) -> DvmBlockTicket {
        DvmBlockTicket {
            generation: ticket.generation,
            request_id: ticket.request_id,
            data_slot: ticket.data_slot,
        }
    }

    fn unmap_dvm_ticket(ticket: DvmBlockTicket) -> crate::io::dvm_block::DvmBlockTicket {
        crate::io::dvm_block::DvmBlockTicket {
            generation: ticket.generation,
            request_id: ticket.request_id,
            data_slot: ticket.data_slot,
        }
    }

    fn map_dvm_error(error: crate::io::dvm_block::DvmBlockError) -> DvmBlockError {
        match error {
            crate::io::dvm_block::DvmBlockError::Unavailable => DvmBlockError::Unavailable,
            crate::io::dvm_block::DvmBlockError::Busy => DvmBlockError::Busy,
            crate::io::dvm_block::DvmBlockError::Invalid => DvmBlockError::Invalid,
            crate::io::dvm_block::DvmBlockError::Protocol => DvmBlockError::Protocol,
            crate::io::dvm_block::DvmBlockError::Revoked => DvmBlockError::Revoked,
            crate::io::dvm_block::DvmBlockError::DeviceFault => DvmBlockError::DeviceFault,
            crate::io::dvm_block::DvmBlockError::Unsupported => DvmBlockError::Unsupported,
            crate::io::dvm_block::DvmBlockError::Cancelled => DvmBlockError::Cancelled,
        }
    }
}

pub mod boot {
    use super::{BootstrapPhase, map_bootstrap_phase};
    use boot_protocol::{BootInfo, BootVolumeIdentity, BootVolumeTransport};

    pub fn init_gui(boot_info_ptr: *const BootInfo) {
        crate::io::gui::init(boot_info_ptr);
    }

    /// The boot framebuffer is allocation-free, while a DVM shared aperture
    /// needs tracked MMIO mapping state. Call only after the kernel heap is
    /// available.
    pub fn init_dvm_display_provider() -> bool {
        crate::io::dvm_display::try_install()
    }

    pub fn init_dvm_network_provider() -> bool {
        crate::io::dvm_network::try_install()
    }

    pub fn init_dvm_block_provider() -> bool {
        crate::io::dvm_block::try_install()
    }

    /// The optional render RPC aperture; `false` is a normal configuration.
    pub fn init_dvm_gpu_rpc_provider() -> bool {
        crate::io::dvm_gpu_rpc::try_install()
    }

    pub fn boot_volume_transport_hint() -> Option<BootVolumeTransport> {
        crate::storage::boot_volume::boot_volume_transport_hint()
    }

    pub fn init_boot_info(boot_info_ptr: *const BootInfo) {
        crate::storage::boot_volume::init_boot_info(boot_info_ptr);
    }

    pub fn boot_volume_identity() -> Option<BootVolumeIdentity> {
        crate::storage::boot_volume::boot_volume_identity()
    }

    pub fn bootstrap_phase() -> BootstrapPhase {
        map_bootstrap_phase(crate::storage::boot_volume::bootstrap_phase())
    }

    pub fn userspace_ready() -> bool {
        crate::storage::boot_volume::userspace_runtime_active()
    }

    pub fn enter_kernel_vfs_runtime() {
        crate::storage::boot_volume::enter_kernel_vfs_runtime();
    }

    pub fn enter_userspace_runtime() {
        crate::storage::boot_volume::enter_userspace_runtime();
    }

}

pub mod console {
    pub fn init_tty() {
        crate::io::tty::init();
    }

    pub fn write(bytes: &[u8]) {
        crate::io::console::write(bytes);
    }
}

/// Render RPC to the DVM's virtio-gpu worker. Mechanism only: admission of
/// which process may open a render node is Ring3 policy upstream.
pub mod gpu_rpc {
    pub use crate::io::dvm_gpu_rpc::{
        CtxInlineIoctl, CtxRing, FenceWaitGuard, GpuRpcCall, GpuRpcClosureError, GpuRpcError,
        GpuRpcReply,
    };

    pub fn ctx_rings_ready() -> bool {
        crate::io::dvm_gpu_rpc::ctx_rings_ready()
    }

    pub fn ring_doorbell_lockfree() {
        crate::io::dvm_gpu_rpc::ring_doorbell_lockfree();
    }

    pub fn alloc_ctx_ring_slot() -> Option<u32> {
        crate::io::dvm_gpu_rpc::alloc_ctx_ring_slot()
    }

    pub fn ctx_ring_from_attach_reply(
        slot: u32,
        context: u32,
        active_gen: u64,
        offset: u64,
        depth: u64,
    ) -> Result<CtxRing, GpuRpcError> {
        crate::io::dvm_gpu_rpc::ctx_ring_from_attach_reply(slot, context, active_gen, offset, depth)
    }

    pub fn attach_ctx_ring(expected_generation: u64, context: u32) -> Result<CtxRing, GpuRpcError> {
        crate::io::dvm_gpu_rpc::attach_ctx_ring(expected_generation, context)
    }

    pub fn detach_ctx_ring(ring: CtxRing) {
        crate::io::dvm_gpu_rpc::detach_ctx_ring(ring);
    }

    pub fn wait_ctx_ring_slice(ready: impl Fn() -> bool) {
        crate::io::dvm_gpu_rpc::wait_ctx_ring_slice(ready);
    }

    pub fn release_ctx_ring_slot(slot: u32) {
        crate::io::dvm_gpu_rpc::release_ctx_ring_slot(slot);
    }

    pub fn rpc_poll_budget_ns() -> u64 {
        crate::io::dvm_gpu_rpc::rpc_poll_budget_ns()
    }

    pub fn record_rpc_poll_hit(elapsed_ns: u64) {
        crate::io::dvm_gpu_rpc::record_rpc_poll_hit(elapsed_ns);
    }

    pub fn record_rpc_poll_miss() {
        crate::io::dvm_gpu_rpc::record_rpc_poll_miss();
    }

    pub fn has_pending_pool_releases() -> bool {
        crate::io::dvm_gpu_rpc::has_pending_pool_releases()
    }

    pub fn has_pending_prime_releases() -> bool {
        crate::io::dvm_gpu_rpc::has_pending_prime_releases()
    }

    pub fn ready() -> bool {
        crate::io::dvm_gpu_rpc::ready()
    }

    pub fn capset_mask() -> u64 {
        crate::io::dvm_gpu_rpc::capset_mask()
    }

    /// PCI identity of the worker's virtio-gpu device (`None` until ready).
    pub fn identity() -> Option<driver_domain_protocol::DvmGpuRpcIdentity> {
        crate::io::dvm_gpu_rpc::identity()
    }

    pub fn generation() -> Option<u64> {
        crate::io::dvm_gpu_rpc::generation()
    }

    /// True once the worker published a valid GPU pool descriptor.
    pub fn pool_ready() -> bool {
        crate::io::dvm_gpu_rpc::pool_ready()
    }

    /// Test images only: the render backend is the pool simulator.
    pub fn pool_sim() -> bool {
        crate::io::dvm_gpu_rpc::pool_sim()
    }

    /// True once the worker descriptor advertises a non-empty pool window.
    pub fn has_pool_window() -> bool {
        crate::io::dvm_gpu_rpc::pool_descriptor().and_then(|d| d.window()).is_some()
    }

    /// The worker's published pool, only when its range is a verified
    /// virtio-pmem window disjoint from the display apertures.
    pub fn verified_pool_window() -> Option<driver_domain_protocol::GpuPoolWindow> {
        let descriptor = crate::io::dvm_gpu_rpc::pool_descriptor()?;
        let window = descriptor.window()?;
        crate::io::dvm_display::verify_gpu_pool_window(window.base, window.bytes).then_some(window)
    }

    /// Publish `WINDOW_QUIESCENT`: every mapping of older generations is gone.
    pub fn publish_window_quiescent(generation: u64) {
        crate::io::dvm_gpu_rpc::publish_window_quiescent(generation);
    }

    /// Queue `BO_UNSHARE` (never blocks).
    pub fn enqueue_pool_unshare(generation: u64, share_id: u64) {
        crate::io::dvm_gpu_rpc::enqueue_pool_release(crate::io::dvm_gpu_rpc::PoolRelease::Share { generation, share_id });
    }

    /// Queue `POOL_RELEASE_GENERATION` (never blocks).
    pub fn enqueue_pool_generation_release(old_generation: u64) {
        crate::io::dvm_gpu_rpc::enqueue_pool_release(crate::io::dvm_gpu_rpc::PoolRelease::Generation { old_generation });
    }

    /// Retry queued pool releases that found the ring full.
    pub fn flush_pool_releases() {
        crate::io::dvm_gpu_rpc::flush_pool_releases();
    }

    pub fn call(
        context: u32,
        op: u16,
        args: [u64; 12],
        payload: &[u8],
        response: &mut [u8],
    ) -> Result<GpuRpcReply, GpuRpcError> {
        crate::io::dvm_gpu_rpc::call(context, op, args, payload, response)
    }

    pub fn call_for_generation(
        expected_generation: u64,
        context: u32,
        op: u16,
        args: [u64; 12],
        payload: &[u8],
        response: &mut [u8],
    ) -> Result<(GpuRpcReply, u64), GpuRpcError> {
        crate::io::dvm_gpu_rpc::call_for_generation(
            expected_generation,
            context,
            op,
            args,
            payload,
            response,
        )
    }

    /// Publish without waiting; see `dvm_gpu_rpc::submit_for_generation`.
    pub fn submit_for_generation(
        expected_generation: u64,
        context: u32,
        op: u16,
        args: [u64; 12],
        payload: &[u8],
        response_capacity: usize,
    ) -> Result<GpuRpcCall, GpuRpcError> {
        crate::io::dvm_gpu_rpc::submit_for_generation(
            expected_generation,
            context,
            op,
            args,
            payload,
            response_capacity,
        )
    }

    /// Try once for transport credit; a miss owns no ticket or payload slot.
    pub fn try_submit_for_generation(
        expected_generation: u64,
        context: u32,
        op: u16,
        args: [u64; 12],
        payload: &[u8],
        response_capacity: usize,
    ) -> Result<Option<GpuRpcCall>, GpuRpcError> {
        crate::io::dvm_gpu_rpc::try_submit_for_generation(
            expected_generation, context, op, args, payload, response_capacity,
        )
    }

    /// Publish with a zero-bounce slot fill closure run outside the state lock.
    pub fn submit_with_fill_for_generation<E>(
        expected_generation: u64,
        context: u32,
        op: u16,
        args: [u64; 12],
        payload_bytes: usize,
        response_capacity: usize,
        fill: impl FnOnce(&mut [u8]) -> Result<(), E>,
    ) -> Result<GpuRpcCall, GpuRpcClosureError<E>> {
        crate::io::dvm_gpu_rpc::submit_with_fill_for_generation(
            expected_generation, context, op, args, payload_bytes, response_capacity, fill,
        )
    }

    /// Wait and invoke `consume` directly on the response slot outside the state lock.
    pub fn wait_with_consume_for_generation<E>(
        call: GpuRpcCall,
        consume: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<(GpuRpcReply, u64), GpuRpcClosureError<E>> {
        crate::io::dvm_gpu_rpc::wait_with_consume_for_generation(call, consume)
    }

    pub fn wait_for_generation(call: GpuRpcCall, response: &mut [u8]) -> Result<(GpuRpcReply, u64), GpuRpcError> {
        crate::io::dvm_gpu_rpc::wait_for_generation(call, response)
    }

    pub fn pause() {
        crate::io::dvm_gpu_rpc::pause();
    }

    pub fn fence_poll_for_generation(
        expected_generation: u64,
        ticket: u64,
    ) -> Result<Option<i32>, GpuRpcError> {
        crate::io::dvm_gpu_rpc::fence_poll_for_generation(expected_generation, ticket)
    }

    pub fn fence_peek_for_generation(
        expected_generation: u64,
        ticket: u64,
    ) -> Result<Option<i32>, GpuRpcError> {
        crate::io::dvm_gpu_rpc::fence_peek_for_generation(expected_generation, ticket)
    }

    pub fn fence_wait_for_generation(
        expected_generation: u64,
        ticket: u64,
        timeout_nanos: u64,
    ) -> Result<i32, GpuRpcError> {
        crate::io::dvm_gpu_rpc::fence_wait_for_generation(
            expected_generation,
            ticket,
            timeout_nanos,
        )
    }

    pub fn fence_wait_peek_for_generation(
        expected_generation: u64,
        ticket: u64,
        timeout_nanos: u64,
    ) -> Result<i32, GpuRpcError> {
        crate::io::dvm_gpu_rpc::fence_wait_peek_for_generation(
            expected_generation,
            ticket,
            timeout_nanos,
        )
    }

    pub fn fence_irq_epoch() -> u64 {
        crate::io::dvm_gpu_rpc::fence_irq_epoch()
    }

    pub fn arm_fence_waiter(task_id: u64) -> (FenceWaitGuard, bool) {
        crate::io::dvm_gpu_rpc::arm_fence_waiter(task_id)
    }

    pub fn fence_release(ticket: u64) {
        crate::io::dvm_gpu_rpc::fence_release(ticket);
    }

    pub fn fence_release_context(context: u32) {
        crate::io::dvm_gpu_rpc::fence_release_context(context);
    }

    /// Non-blocking DVM PRIME export release safe for descriptor `Drop`.
    pub fn enqueue_prime_release(provider_generation: u64, export_id: u64) {
        crate::io::dvm_gpu_rpc::enqueue_prime_release(provider_generation, export_id);
    }

    /// Retry queued PRIME releases that could not enter the ring during `Drop`.
    pub fn flush_prime_releases() {
        crate::io::dvm_gpu_rpc::flush_prime_releases();
    }
}

pub mod network {
    pub use crate::network::{PACKET_MTU, PacketError, PacketReceiveMode, PacketTransportStatus};
    pub use crate::io::dvm_network::{
        DvmTransportPublicationGuard, EndpointNetWait, PacketProgress, ParkedNetWait,
    };

    /// Acquire in sleepable context before the registry mutation spinlock.
    /// The authorized registrar resets predecessor authority only on commit.
    pub fn begin_dvm_transport_publication() -> DvmTransportPublicationGuard<'static> {
        crate::io::dvm_network::begin_transport_publication()
    }

    /// Read the live L0-only observation without consuming input or granting
    /// access to DVM networking. The caller still owns authorization.
    pub fn host_session_observation_word() -> Option<u64> {
        crate::input::dvm_ring::host_session_observation().map(|observation| observation.encode())
    }

    /// The exact owner/epoch is revalidated while the transport lease is held.
    /// The callback must be bounded, nonblocking registry validation only.
    pub fn transport_status(authorize: impl FnOnce() -> bool) -> Result<PacketTransportStatus, PacketError> {
        crate::network::transport_status(authorize)
    }

    pub fn transmit_batch(records: &[u8], frames: usize, authorize: impl FnOnce() -> bool) -> Result<usize, PacketError> {
        crate::network::transmit_batch(records, frames, authorize)
    }

    pub fn transmit_batch_pages(
        pages: &[*mut u8],
        base: usize,
        bytes: usize,
        frames: usize,
        authorize: impl FnOnce() -> bool,
    ) -> Result<usize, PacketError> {
        crate::network::transmit_batch_pages(pages, base, bytes, frames, authorize)
    }

    pub fn receive_batch(
        out: &mut [u8],
        max_frames: usize,
        authorize: impl FnOnce() -> bool,
    ) -> Result<(usize, usize), PacketError> {
        crate::network::receive_batch(out, max_frames, authorize)
    }

    pub fn receive_batch_pages(
        pages: &[*mut u8],
        base: usize,
        cap: usize,
        max_frames: usize,
        authorize: impl FnOnce() -> bool,
    ) -> Result<(usize, usize), PacketError> {
        crate::network::receive_batch_pages(pages, base, cap, max_frames, authorize)
    }

    pub fn receive_mode(authorize: impl FnOnce() -> bool) -> Result<PacketReceiveMode, PacketError> {
        crate::network::receive_mode(authorize)
    }

    pub fn tx_caps(authorize: impl FnOnce() -> bool) -> Result<u64, PacketError> {
        crate::network::tx_caps(authorize)
    }

    /// Enrol the selected network progress source on this task's IPC receive.
    pub fn prepare_endpoint_net_wait(
        progress: PacketProgress,
        authorize: impl FnOnce() -> bool,
    ) -> Result<Option<EndpointNetWait>, PacketError> {
        crate::io::dvm_network::prepare_endpoint_net_wait(progress, authorize)
    }

    pub fn arm_parked_net_wait(wait: EndpointNetWait) -> ParkedNetWait {
        crate::io::dvm_network::arm_parked_net_wait(wait)
    }

    pub fn take_parked_net_wait(
        parked: ParkedNetWait,
        expected_task: u64,
    ) -> Option<EndpointNetWait> {
        crate::io::dvm_network::take_parked_net_wait(parked, expected_task)
    }

    /// End a predecessor's network park without modifying the successor's lease.
    pub fn notify_owner_revoked() { crate::io::dvm_network::wake_receive_waiter(); }

    pub fn grant_dvm_transport_lease(generation: u32, authorize: impl FnOnce() -> bool) -> bool {
        crate::io::dvm_network::grant_transport_lease(generation, authorize)
    }

    pub fn revoke_dvm_transport_lease(generation: u32, authorize: impl FnOnce() -> bool) -> bool {
        crate::io::dvm_network::revoke_transport_lease(generation, authorize)
    }

    pub fn reset_dvm_transport_lease(authorize: impl FnOnce() -> bool) -> bool {
        crate::io::dvm_network::reset_transport_lease(authorize)
    }
}

pub mod input {
    pub mod transport {
        pub use crate::input::dvm_ring::InputTransportDebugSnapshot;

        pub fn debug_snapshot() -> InputTransportDebugSnapshot {
            crate::input::dvm_ring::debug_snapshot()
        }

        pub fn has_pending_records() -> bool {
            crate::input::dvm_ring::has_pending_records()
        }

        pub fn arm_consumer_wake() -> bool {
            crate::input::dvm_ring::arm_consumer_wake()
        }

        /// Admission-readiness epoch; snapshot before inspecting admission state.
        pub fn admission_epoch() -> u64 {
            crate::input::dvm_ring::admission_epoch()
        }

        /// The aperture was refused for a sticky reason; no event can admit it.
        pub fn install_refused() -> bool {
            crate::input::dvm_ring::install_refused()
        }

        pub fn arm_input_waiter(task_id: u64) -> bool {
            crate::input::wait_queue::arm_input_waiter(task_id)
        }

        pub fn disarm_input_waiter(task_id: u64) -> bool {
            crate::input::wait_queue::disarm_input_waiter(task_id)
        }

        pub fn arm_inputd_ingestion_waiter(task_id: u64) -> bool {
            crate::input::wait_queue::arm_inputd_ingestion_waiter(task_id)
        }

        pub fn disarm_inputd_ingestion_waiter(task_id: u64) -> bool {
            crate::input::wait_queue::disarm_inputd_ingestion_waiter(task_id)
        }

        pub fn withdraw_policy_consumer() {
            crate::input::dvm_ring::withdraw_policy_consumer();
        }
    }

    pub fn init() {
        crate::input::init();
    }

    /// Bounded hardware transport drain for the capability-gated Linux-DVM
    /// input ingress broker. Input policy and event translation stay in
    /// `inputd`.
    pub fn service_dvm_input_pending(
        dest: &mut [rustos_user_abi::syscall::InputDvmRecordWire],
    ) -> usize {
        crate::input::service_dvm_input_pending(dest)
    }

    pub fn mark_dvm_policy_consumer_ready() -> bool {
        crate::input::mark_dvm_policy_consumer_ready()
    }
}

pub mod device {
    pub use crate::io::device::display::PinnedDisplayPresent;
    pub use crate::io::device::{DeviceAccessKind, DeviceError, DeviceHandle, DeviceId};

    pub fn ioctl_from_user(
        handle: kernel_object::api::device::DeviceHandle,
        process_id: u64,
        process_state: &mut crate::user::process_state::UserProcessState,
        request: u64,
        arg: u64,
    ) -> Result<u64, DeviceError> {
        crate::io::device::ioctl_from_user(handle.into(), process_id, process_state, request, arg)
    }

    /// Exact RustOS display-device ABI entry used when VFS represents
    /// `/dev/display0` as a remote device handle. Policy routing remains in
    /// devmgrd/uiserver; this is only the common user-copy/handle substrate.
    pub fn ioctl_display_from_user(
        process_id: u64,
        process_state: &mut crate::user::process_state::UserProcessState,
        request: u64,
        arg: u64,
    ) -> Result<u64, DeviceError> {
        crate::io::device::display::ioctl(process_id, process_state, request, arg)
    }

    pub fn display_gpu_atlas_create_slot_from_user(
        process_state: &crate::user::process_state::UserProcessState,
        request: u64,
        arg: u64,
    ) -> Option<u32> {
        crate::io::device::display::gpu_atlas_create_slot_from_user(process_state, request, arg)
    }

    pub fn prepare_display_ioctl(request: u64, gpu_atlas_create_slot: Option<u32>) {
        crate::io::device::display::prepare_ioctl(request, gpu_atlas_create_slot);
    }
}

pub mod tty {
    pub use crate::io::session::ConsoleSessionHandle;

    pub fn disarm_input_waiter(task_id: u64) -> bool {
        crate::io::tty::disarm_input_waiter(task_id)
    }

    pub fn write_to_session(session: ConsoleSessionHandle, bytes: &[u8]) -> usize {
        crate::io::tty::write_to_session(session, bytes)
    }

    pub fn read_input_for_session(session: ConsoleSessionHandle, dest: &mut [u8]) -> usize {
        crate::io::tty::read_input_for_session(session, dest)
    }

    pub fn read_input_blocking_for_session(
        session: ConsoleSessionHandle,
        dest: &mut [u8],
    ) -> usize {
        crate::io::tty::read_input_blocking_for_session(session, dest)
    }
}

pub mod session {
    pub use crate::io::session::ConsoleSessionHandle;
}

pub mod io {
    pub mod gui {
        pub use crate::io::gui::GuiDisplayInfo;

        pub fn display_info() -> Option<GuiDisplayInfo> {
            crate::io::gui::display_info()
        }

        pub fn is_userspace_display_active() -> bool {
            crate::io::gui::is_userspace_display_active()
        }
    }
}

pub mod vfs {
    use super::VfsError;
    use alloc::string::ToString;

    pub fn init() {}

    pub fn normalize_kernel_path(path: &str) -> Result<alloc::string::String, VfsError> {
        if path.starts_with('/') {
            Ok(path.to_string())
        } else {
            Err(VfsError::InvalidArgument)
        }
    }

    fn boot_image_path(path: &str) -> Result<&str, VfsError> {
        let path = path.strip_prefix('/').unwrap_or(path);
        if path.is_empty() {
            return Err(VfsError::InvalidArgument);
        }
        if path.starts_with("services/")
            || path.starts_with("apps/")
            || path.starts_with("applications/")
            || path.starts_with("etc/")
            || path.starts_with("lib/")
            || path.starts_with("lib64/")
            || path.starts_with("usr/lib/")
            || path.starts_with("usr/lib64/")
            || path.starts_with("system/")
        {
            Ok(path)
        } else {
            Err(VfsError::Unsupported)
        }
    }

    fn map_boot_volume_error(error: crate::storage::boot_volume::BootstrapImageError) -> VfsError {
        match error {
            crate::storage::boot_volume::BootstrapImageError::NotFound => VfsError::NotFound,
            crate::storage::boot_volume::BootstrapImageError::Unavailable => VfsError::Unsupported,
            crate::storage::boot_volume::BootstrapImageError::Invalid => VfsError::InvalidArgument,
        }
    }

    pub fn read_path_to_vec_for_kernel(path: &str) -> Result<alloc::vec::Vec<u8>, VfsError> {
        let path = boot_image_path(path)?;
        crate::storage::boot_volume::read_file_to_vec(path).map_err(map_boot_volume_error)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn bootstrap_transport_failure_is_not_reported_as_missing_file() {
            assert_eq!(
                map_boot_volume_error(
                    crate::storage::boot_volume::BootstrapImageError::Unavailable
                ),
                VfsError::Unsupported
            );
            assert_eq!(
                map_boot_volume_error(crate::storage::boot_volume::BootstrapImageError::NotFound),
                VfsError::NotFound
            );
        }
    }
}

/// Fixed GUI-DVM app-buffer transport. Callers must hold the authenticated
/// service publication lease and retain the allocation capability.
pub mod gpu_control {
    pub fn epoch() -> u64 { crate::io::dvm_display::gpu_wake_epoch() }
    pub fn arm(tid: u64) -> bool { crate::io::dvm_display::arm_gpu_wake(tid) }
    pub fn disarm(tid: u64) { crate::io::dvm_display::disarm_gpu_wake(tid); }
    /// Latch a content-free UI-work hint under the exact service publication.
    /// Only the caller holding that guard may use the returned task; it must
    /// release the guard before calling into the scheduler.
    pub fn latch_owner_hint() -> u64 { crate::io::dvm_display::latch_gpu_wake() }
    /// Wake the old waiter after service authority has been withdrawn.
    pub fn notify_owner_revoked() { crate::io::dvm_display::publish_gpu_wake(); }
}

pub mod app_buffer {
    pub use crate::io::dvm_display::AppBufferTransportError;
    /// A content-free hint; the waiter must revalidate the service lease.
    pub fn notify_owner_revoked() { crate::io::dvm_display::notify_app_buffer_owner_revoked(); }
    /// Verified physical address of `[offset, offset+len)` in the app aperture.
    pub fn aperture_phys(offset: u64, len: u64) -> Option<u64> {
        crate::io::dvm_display::app_buffer_aperture_phys(offset, len)
    }
    pub fn read_range(offset: u64, dst: &mut [u8]) -> bool {
        crate::io::dvm_display::app_buffer_read_range(offset, dst)
    }
    pub fn scrub_range(offset: u64, len: u64) -> bool {
        crate::io::dvm_display::app_buffer_scrub_range(offset, len)
    }
    pub fn begin(capability: &kernel_ps::api::handles::BufferCapability,
                 record: driver_domain_protocol::DvmAppBuffer, revoke: bool)
        -> Result<u64, AppBufferTransportError>
    {
        crate::io::dvm_display::begin_app_buffer(capability, record, revoke)
    }
    pub fn pending(sequence: u64) -> Result<bool, AppBufferTransportError> {
        crate::io::dvm_display::app_buffer_pending(sequence)
    }
    pub fn arm_waiter(task: u64) -> bool {
        crate::io::dvm_display::arm_app_buffer_waiter(task)
    }
    pub fn disarm_waiter(task: u64) {
        crate::io::dvm_display::disarm_app_buffer_waiter(task)
    }
    pub fn take(sequence: u64)
        -> Result<Option<kernel_ps::api::handles::BufferCapability>, AppBufferTransportError>
    {
        crate::io::dvm_display::take_app_buffer(sequence)
    }
}

//! STATE and device aperture are modeled, not the MMIO transport or header validation.
struct LoomPayload(loom::cell::UnsafeCell<u8>);
impl LoomPayload {
    fn new() -> Self { Self(loom::cell::UnsafeCell::new(0)) }
    fn store(&self, value: u8) { self.0.with_mut(|p| unsafe { *p = value }); }
    fn load(&self) -> u8 { self.0.with(|p| unsafe { *p }) }
}
struct ShuttlePayload(shuttle::sync::atomic::AtomicU8);
impl ShuttlePayload {
    fn new() -> Self { Self(shuttle::sync::atomic::AtomicU8::new(0)) }
    fn store(&self, value: u8) { self.0.store(value, shuttle::sync::atomic::Ordering::Relaxed); }
    fn load(&self) -> u8 { self.0.load(shuttle::sync::atomic::Ordering::Relaxed) }
}
macro_rules! block_ticket {
    ($module:ident, $tool:ident, $payload:ident, $run:path) => {
mod $module {
use super::$payload as Payload;
use driver_domain_protocol::{DvmBlockRequest, DvmBlockCompletion, DvmBlockOperation,
    DvmBlockCompletionStatus, DvmBlockDisk, DvmBlockHeader, DVM_BLOCK_FEATURE_WRITEBACK,
    DVM_BLOCK_QUEUE_DEPTH};
use $tool::{sync::{Arc, Mutex}, thread};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DvmBlockTicket { generation: u64, request_id: u64, data_slot: u32 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DvmBlockError { Revoked, Cancelled, Invalid, DeviceFault, Unsupported, Protocol }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DvmBlockPoll { Pending, Completed(usize) }
#[derive(Clone, Copy)]
struct PendingRequest { request: DvmBlockRequest, completion: Option<DvmBlockCompletion>, cancelled: bool }
struct DvmBlockState { geometry: DvmBlockHeader, pending: [Option<PendingRequest>; DVM_BLOCK_QUEUE_DEPTH as usize] }
impl DvmBlockState {
    fn drain_completions(&mut self) -> Result<(), DvmBlockError> { Ok(()) }
}
fn data_slot(_: &DvmBlockState, _: usize) -> Option<*const u8> { None }
mod ticket {
    include!(concat!(env!("OUT_DIR"), "/", stringify!($tool), "/dvm_block_ticket.rs"));
}
fn request(id: u64) -> PendingRequest {
    PendingRequest { request: DvmBlockRequest { generation: 1, request_id: id, operation_id: 0,
        operation: DvmBlockOperation::Read, flags: 0, data_slot: 0, disk: 0, sector: 0, data_len: 1 },
        completion: None, cancelled: false }
}
fn completion(id: u64) -> DvmBlockCompletion {
    DvmBlockCompletion { generation: 1, request_id: id, operation_id: 0, status: DvmBlockCompletionStatus::Success,
        data_slot: 0, completed_bytes: 1, durable_through_operation_id: 0 }
}
#[test]
fn dvm_block_ticket_cancel_completion_reuse() {
    $run(|| {
        let old = DvmBlockTicket { generation: 1, request_id: 1, data_slot: 0 };
        let new = DvmBlockTicket { request_id: 2, ..old };
        let mut state = DvmBlockState { geometry: DvmBlockHeader::new(1, 1024 * 1024, 4096, 4096, driver_domain_protocol::DVM_BLOCK_REQUIRED_FEATURES).with_epoch_signature([1; 64]), pending: [None; DVM_BLOCK_QUEUE_DEPTH as usize] };
        state.pending[0] = Some(request(1));
        let state = Arc::new(Mutex::new(state));
        let payload = Arc::new(Payload::new());
        let (s, p) = (state.clone(), payload.clone());
        let device = thread::spawn(move || {
            let mut s = s.lock().unwrap();
            assert!(!ticket::completion_matches(s.geometry, s.pending[0].unwrap().request, completion(2)));
            assert!(ticket::completion_matches(s.geometry, s.pending[0].unwrap().request, completion(1)));
            p.store(11);
            if ticket::accept_completion(s.pending[0].as_mut().unwrap(), completion(1)) {
                s.pending[0] = None;
            }
        });
        let s = state.clone();
        let cancel = thread::spawn(move || s.lock().unwrap().cancel(old));
        device.join().unwrap();
        assert_eq!(cancel.join().unwrap(), Ok(()));
        let mut s = state.lock().unwrap();
        assert!(s.pending[0].is_none());
        // Reuse the physical slot for disk 1 within the same aperture epoch.
        let mut second = request(2);
        second.request.disk = 1;
        s.geometry.extra_disks = 1;
        let extra = DvmBlockDisk {
            capacity_sectors: s.geometry.capacity_sectors,
            logical_block_size: s.geometry.logical_block_size,
            physical_block_size: s.geometry.physical_block_size,
            features: s.geometry.features | DVM_BLOCK_FEATURE_WRITEBACK,
            flags: 0,
            signature: [2; 64],
        };
        let view = s.geometry.disk_view(&[extra], second.request.disk).unwrap();
        assert!(!ticket::completion_matches(view, second.request, completion(1)));
        assert!(ticket::completion_matches(view, second.request, completion(2)));
        // An unflushed WRITE can complete on disk 1 (writeback enabled),
        // but not on the boot disk. Identical geometry must not hide a
        // wrong-disk policy lookup.
        let write = DvmBlockRequest { operation: DvmBlockOperation::Write, operation_id: 7, ..second.request };
        let write_done = DvmBlockCompletion { operation_id: 7, ..completion(2) };
        assert!(ticket::completion_matches(view, write, write_done));
        assert!(!ticket::completion_matches(s.geometry, write, write_done));
        s.pending[0] = Some(second);
        payload.store(42);
        assert_eq!(s.cancel(DvmBlockTicket { data_slot: DVM_BLOCK_QUEUE_DEPTH, ..new }), Err(DvmBlockError::Revoked));
        assert_eq!(s.cancel(old), Err(DvmBlockError::Revoked));
        assert_eq!(s.finish(old), Err(DvmBlockError::Invalid));
        assert_eq!(s.poll_ready(DvmBlockTicket { generation: 2, ..new }, 1), Err(DvmBlockError::Revoked));
        ticket::accept_completion(s.pending[0].as_mut().unwrap(), completion(2));
        let mut out = [0];
        assert_eq!(s.poll_with_copy(new, &mut out, |_, _, out| { out[0] = payload.load(); Ok(()) }), Ok(DvmBlockPoll::Completed(1)));
        assert_eq!(out, [42]);
        assert_eq!(s.finish(new), Ok(()));
    });
}
}
    };
}
block_ticket!(loom_ticket, loom, LoomPayload, crate::ring3_concurrency::loom_run);
block_ticket!(shuttle_ticket, shuttle, ShuttlePayload, crate::ring3_concurrency::shuttle_run);

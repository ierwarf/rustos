//! Input IPC payload staging, copyout, stats merging, and commercial-max policy.
//!
//! - **Owner:** `inputd` owns read payload serialization, stats merging, and
//!   request envelope/capability validation.
//! - **Boundary:** Client read lengths, commercial-max headers, and raw IPC
//!   buffers are untrusted until validated against ABI bounds.
//! - **Lifecycle:** Stage into scratch buffer without mutating queue custody,
//!   commit bounded copyout via kernel broker, then consume staged prefix.
//! - **Concurrency:** Called with queue guard held only for in-memory staging;
//!   broker stats and copyout syscalls never wait on devices.
//! - **Failure:** Oversized/malformed requests return `EINVAL`; copyout failure
//!   leaves queue custody untouched.
//! - **Forbidden:** No unvalidated slice cast and no partial queue consumption
//!   before copyout succeeds.
//! - **Evidence:** `input-delivery-lifecycle` and `input-policy` boundary.

use super::*;

#[derive(Default)]
pub(super) struct StagedInputRead {
    pub(super) bytes: usize,
    pub(super) native: usize,
    pub(super) old_tail: usize,
    pub(super) new_tail: [input_evdev::LinuxInputEvent; input_evdev::MAX_EVDEV_EVENTS_PER_INPUT_EVENT],
    pub(super) new_tail_len: usize,
}

impl StagedInputRead {
    pub(super) fn consume(self, queue: &mut InputQueue) {
        queue.consume_prefix(self.native);
        drop(queue.evdev_tail.drain(..self.old_tail));
        queue.evdev_tail.extend(&self.new_tail[..self.new_tail_len]);
    }
}

pub(super) fn stage_native_payload(
    queue: &InputQueue,
    payload: &mut [u8; INPUTD_READ_PAYLOAD_CAPACITY],
    requested: usize,
) -> Result<StagedInputRead, i32> {
    let event_size = size_of::<input_evdev::InputEvent>();
    if requested < event_size { return Err(libc::EINVAL); }
    let capacity = (requested.min(payload.len()) / event_size).min(queue.len());
    if capacity == 0 { return Ok(StagedInputRead::default()); }
    let (front, back) = queue.events.as_slices();
    let front_count = capacity.min(front.len());
    let mut written = 0;
    for events in [&front[..front_count], &back[..capacity - front_count]] {
        let bytes_len = std::mem::size_of_val(events);
        // SAFETY: UiInputEvent is an initialized, padding-free repr(C) record.
        let bytes = unsafe { slice::from_raw_parts(events.as_ptr().cast::<u8>(), bytes_len) };
        payload[written..written + bytes_len].copy_from_slice(bytes);
        written += bytes_len;
    }
    Ok(StagedInputRead { bytes: written, native: capacity, ..StagedInputRead::default() })
}

pub(super) fn stage_evdev_payload(
    queue: &InputQueue,
    payload: &mut [u8; INPUTD_READ_PAYLOAD_CAPACITY],
    requested: usize,
) -> Result<StagedInputRead, i32> {
    thread_local! {
        static EVDEV_SCRATCH: std::cell::RefCell<Vec<input_evdev::LinuxInputEvent>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }
    let event_size = size_of::<input_evdev::LinuxInputEvent>();
    let output_capacity = requested.min(payload.len()) / event_size;
    if output_capacity == 0 { return Err(libc::EINVAL); }
    if !queue.levels()[1] { return Ok(StagedInputRead::default()); }
    EVDEV_SCRATCH.with(|scratch| {
        let mut scratch = scratch.borrow_mut();
        if scratch.len() < output_capacity {
            scratch.resize(output_capacity, input_evdev::LinuxInputEvent::default());
        }
        let output = &mut scratch[..output_capacity];
        let mut plan = StagedInputRead::default();
        // A short read may leave a packet suffix, including SYN_REPORT.
        plan.old_tail = queue.evdev_tail.len().min(output_capacity);
        for (dst, src) in output.iter_mut().zip(queue.evdev_tail.iter()).take(plan.old_tail) {
            *dst = *src;
        }
        let mut written = plan.old_tail;
        // Non-translating native events do not truncate the walk at a false
        // empty result. Only the plan advances until copyout has succeeded.
        while written == 0 && plan.native < queue.len() {
            let per_input = input_evdev::MAX_EVDEV_EVENTS_PER_INPUT_EVENT;
            if output_capacity < per_input {
                let mut packet = [input_evdev::LinuxInputEvent::default(); input_evdev::MAX_EVDEV_EVENTS_PER_INPUT_EVENT];
                let count = input_evdev::translate_input_events_to_evdev(
                    std::slice::from_ref(&queue.events[plan.native]), &mut packet,
                ).map_err(|_| libc::EINVAL)?;
                plan.native += 1;
                written = count.min(output_capacity);
                output[..written].copy_from_slice(&packet[..written]);
                plan.new_tail_len = count - written;
                plan.new_tail[..plan.new_tail_len].copy_from_slice(&packet[written..count]);
                continue;
            }
            let max_input = (output_capacity / per_input)
                .min(queue.len() - plan.native)
                .min(input_evdev::MAX_INPUT_EVENTS_PER_READ);
            let (front, back) = queue.events.as_slices();
            let front_offset = plan.native.min(front.len());
            let back_offset = plan.native.saturating_sub(front.len());
            let front_count = max_input.min(front.len() - front_offset);
            written = input_evdev::translate_input_events_to_evdev(
                &front[front_offset..front_offset + front_count], output,
            ).map_err(|_| libc::EINVAL)?;
            written += input_evdev::translate_input_events_to_evdev(
                &back[back_offset..back_offset + max_input - front_count], &mut output[written..],
            ).map_err(|_| libc::EINVAL)?;
            plan.native += max_input;
        }
        plan.bytes = written * event_size;
        // SAFETY: every record in the prefix was initialized above and the
        // repr(C) LinuxInputEvent layout has no padding.
        let bytes = unsafe { slice::from_raw_parts(output.as_ptr().cast::<u8>(), plan.bytes) };
        payload[..plan.bytes].copy_from_slice(bytes);
        Ok(plan)
    })
}

#[cfg(test)]
pub(super) fn fill_native_payload(queue: &mut InputQueue, payload: &mut [u8; INPUTD_READ_PAYLOAD_CAPACITY], len: usize) -> Result<usize, i32> {
    let staged = stage_native_payload(queue, payload, len)?;
    let written = staged.bytes;
    staged.consume(queue);
    Ok(written)
}

#[cfg(test)]
pub(super) fn fill_evdev_payload(queue: &mut InputQueue, payload: &mut [u8; INPUTD_READ_PAYLOAD_CAPACITY], len: usize) -> Result<usize, i32> {
    let staged = stage_evdev_payload(queue, payload, len)?;
    let written = staged.bytes;
    staged.consume(queue);
    Ok(written)
}

pub(super) fn commit_read_copyout(request: &InputdIpcRequest, source: &[u8]) -> Result<(), i32> {
    let args = InputdReadCommitArgs {
        request: *request,
        source_ptr: if source.is_empty() { 0 } else { source.as_ptr() as u64 },
        source_len: source.len() as u64,
    };
    let result = syscall1(
        rustos_user_abi::syscall::SYS_RUSTOS_INPUT_READ_COMMIT_BROKER,
        (&args as *const InputdReadCommitArgs) as u64,
    );
    if result == 0 { Ok(()) } else if result < 0 { Err(last_errno()) } else { Err(libc::EPROTO) }
}

pub(super) fn fetch_stats(queue: &InputQueue) -> Result<InputStatsWire, i32> {
    let mut stats = fetch_broker_stats()?;
    merge_queue_stats(&mut stats, queue);
    Ok(stats)
}

pub(super) fn fetch_broker_stats() -> Result<InputStatsWire, i32> {
    let mut stats = InputStatsWire::default();
    let args = InputStatsBrokerArgs {
        abi_version: INPUTD_IPC_ABI_VERSION,
        reserved0: 0,
        reserved1: 0,
        out_stats_ptr: (&mut stats as *mut InputStatsWire) as u64,
    };
    let result = syscall1(
        SYS_RUSTOS_INPUT_STATS_BROKER,
        (&args as *const InputStatsBrokerArgs) as u64,
    );
    if result < 0 {
        return Err(last_errno());
    }
    Ok(stats)
}

pub(super) fn merge_queue_stats(stats: &mut InputStatsWire, queue: &InputQueue) {
    stats.queued = stats.queued.saturating_add(queue.len() as u64);
    stats.dropped_discrete = stats
        .dropped_discrete
        .saturating_add(queue.dropped_discrete);
    stats.dropped_lossy = stats.dropped_lossy.saturating_add(queue.dropped_lossy);
    stats.readiness_generation = queue.readiness_generation;
}


pub(super) fn dispatch_commercial_request(
    request: &CommercialMaxProtocolRequest,
    response: &mut CommercialMaxProtocolResponse,
    queue: &mut InputQueue,
) -> Result<(), i32> {
    match request.header.op {
        COMMERCIAL_MAX_INPUTD_OP_INPUT_READER => {
            response.value0 = match request.arg0 {
                value if value == u64::from(INPUTD_ACCESS_NATIVE) => {
                    request.arg1.min(INPUTD_MAX_NATIVE_READ_BYTES)
                }
                value if value == u64::from(INPUTD_ACCESS_EVDEV) => {
                    request.arg1.min(INPUTD_MAX_EVDEV_READ_BYTES)
                }
                _ => return Err(libc::EINVAL),
            };
            response.capability = input_capability("reader", request.header.op);
            write_stats_payload(queue, response)
        }
        COMMERCIAL_MAX_INPUTD_OP_EVDEV_TRANSLATE => {
            response.value0 = input_evdev::MAX_EVDEV_EVENTS_PER_INPUT_EVENT as u64;
            response.value1 = input_evdev::MAX_INPUT_EVENTS_PER_READ as u64;
            response.capability = input_capability("evdev", request.header.op);
            Ok(())
        }
        COMMERCIAL_MAX_INPUTD_OP_LAYOUT_POLICY => {
            response.descriptor_count = 1;
            response.descriptors[0] = input_descriptor("keyboard-layout", request.header.op);
            Ok(())
        }
        COMMERCIAL_MAX_INPUTD_OP_DROP_POLICY => {
            response.value0 = INPUTD_QUEUE_MAX_EVENTS as u64;
            response.value1 = queue.dropped_lossy;
            response.descriptor_count = 1;
            response.descriptors[0] = input_descriptor("lossy-drop-oldest", request.header.op);
            Ok(())
        }
        COMMERCIAL_MAX_INPUTD_OP_INPUT_STATS => write_stats_payload(queue, response),
        _ => Err(libc::EINVAL),
    }
}

pub(super) fn validate_commercial_request(request: &CommercialMaxProtocolRequest) -> Result<(), i32> {
    if !request.has_valid_envelope() || request.header.protocol != COMMERCIAL_MAX_PROTOCOL_INPUTD {
        return Err(libc::EINVAL);
    }
    match request.header.op {
        COMMERCIAL_MAX_INPUTD_OP_INPUT_READER
            if matches!(
                request.arg0,
                value if value == u64::from(INPUTD_ACCESS_NATIVE)
                    || value == u64::from(INPUTD_ACCESS_EVDEV)
            ) =>
        {
            Ok(())
        }
        COMMERCIAL_MAX_INPUTD_OP_EVDEV_TRANSLATE
        | COMMERCIAL_MAX_INPUTD_OP_LAYOUT_POLICY
        | COMMERCIAL_MAX_INPUTD_OP_DROP_POLICY
        | COMMERCIAL_MAX_INPUTD_OP_INPUT_STATS => Ok(()),
        _ => Err(libc::EINVAL),
    }
}

pub(super) fn write_stats_payload(
    queue: &InputQueue,
    response: &mut CommercialMaxProtocolResponse,
) -> Result<(), i32> {
    let stats = fetch_stats(queue)?;
    response.value0 = response.value0.max(stats.queued);
    response.value1 = stats.dropped_lossy;
    response.payload_len = write_payload_struct(&stats, &mut response.payload);
    response.descriptor_count = 1;
    response.descriptors[0] = input_descriptor("stats", COMMERCIAL_MAX_INPUTD_OP_INPUT_STATS);
    Ok(())
}

pub(super) fn validate(received: usize, request: &InputdIpcRequest) -> Result<(), i32> {
    if received != size_of::<InputdIpcRequest>()
        || request.version != INPUTD_IPC_ABI_VERSION
        || request.flags & !INPUTD_READ_FLAG_NONBLOCK != 0
        || request.reserved0 != 0
        || request.reserved1 != 0
    {
        return Err(libc::EINVAL);
    }
    match request.op {
        INPUTD_IPC_OP_PING | INPUTD_IPC_OP_STATS if request.read_permit == 0 => Ok(()),
        INPUTD_IPC_OP_READ
            if request.read_permit != 0
                && request.flags == INPUTD_READ_FLAG_NONBLOCK
                && (1..=INPUTD_READ_PAYLOAD_CAPACITY as u64).contains(&request.requested_len) => Ok(()),
        _ => Err(libc::EINVAL),
    }
}

pub(super) fn input_descriptor(label: &str, op: u16) -> CommercialMaxProtocolDescriptorWire {
    let mut descriptor = CommercialMaxProtocolDescriptorWire {
        protocol: COMMERCIAL_MAX_PROTOCOL_INPUTD,
        op,
        service_id: IPC_SERVICE_INPUTD,
        value0: INPUTD_QUEUE_MAX_EVENTS as u64,
        ..CommercialMaxProtocolDescriptorWire::default()
    };
    copy_label(
        label.as_bytes(),
        &mut descriptor.name,
        &mut descriptor.name_len,
    );
    descriptor
}

pub(super) fn input_capability(label: &str, op: u16) -> CommercialMaxCapabilityLeaseWire {
    let mut capability = CommercialMaxCapabilityLeaseWire {
        lease_id: op as u64,
        service_id: IPC_SERVICE_INPUTD,
        generation: INPUTD_QUEUE_MAX_EVENTS as u64,
        ..CommercialMaxCapabilityLeaseWire::default()
    };
    copy_label(
        label.as_bytes(),
        &mut capability.label,
        &mut capability.label_len,
    );
    capability
}

pub(super) fn copy_label(src: &[u8], dest: &mut [u8], len: &mut u16) {
    let count = src.len().min(dest.len());
    dest[..count].copy_from_slice(&src[..count]);
    *len = count as u16;
}

pub(super) fn write_payload_struct<T>(value: &T, dest: &mut [u8]) -> u32 {
    // SAFETY: `value` is a live `&T` and the view is exactly `size_of::<T>()` bytes,
    // read-only and copied immediately. Callers pass `repr(C)` integer wire structs
    // without padding (InputStatsWire: eight u64, two u32, one u64).
    let bytes = unsafe { slice::from_raw_parts((value as *const T).cast::<u8>(), size_of::<T>()) };
    let count = bytes.len().min(dest.len());
    dest[..count].copy_from_slice(&bytes[..count]);
    count as u32
}

pub(super) fn read_unaligned<T: Copy>(buffer: &[u8]) -> T {
    assert!(buffer.len() >= size_of::<T>());
    // SAFETY: the assert guarantees `size_of::<T>()` readable bytes; `read_unaligned`
    // needs no alignment, and `T: Copy` wire types are plain integers for which
    // every bit pattern is valid.
    unsafe { core::ptr::read_unaligned(buffer.as_ptr().cast::<T>()) }
}


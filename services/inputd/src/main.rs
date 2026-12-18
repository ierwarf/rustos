//! Input transport consumer, validation, session policy, and readiness owner.
//!
//! - **Owner:** `inputd` owns DVM record validation, translation, session
//!   authority, policy queue, and readiness generation.
//! - **Boundary:** Transport records, session changes, reader authorization,
//!   and cross-service lifecycle replies are untrusted.
//! - **Lifecycle:** Acquire exact consumer lease, ingest bounded batches,
//!   validate/translate, publish generation, authorize/read, reset/revoke, and
//!   withdraw on owner exit.
//! - **Concurrency:** Ingestion uses atomic arm/recheck and bounded queue turns;
//!   local locks are released before netd/session authority calls.
//! - **Failure:** Malformed sequence/checksum/input, queue pressure, timeout,
//!   consumer exit, session reset, and transport revoke preserve edge events
//!   or fail explicitly.
//! - **Forbidden:** No ring0 decode, polling, lossy key/button coalescing,
//!   foreign reader, or native-device fallback.
//! - **Evidence:** `input-delivery-lifecycle`, `dvm-input-ingress`, and
//!   `waitset`.
use std::collections::VecDeque;
use std::io::Write;
use std::mem::size_of;
use std::slice;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, MutexGuard};
use std::thread;
use std::time::Duration;

mod dvm_protocol;
mod dvm_session_sync;
mod queue_handoff;
mod service_loop;

use keyboard_core::{KeyAction, KeyboardDriver, KeyboardEvent};
use rustos_user_abi::syscall::{
    identity_is_exact_sender, CommercialMaxCapabilityLeaseWire,
    CommercialMaxProtocolDescriptorWire, CommercialMaxProtocolRequest,
    CommercialMaxProtocolResponse, InputDvmRecordWire, InputIngestBrokerArgs, InputIngressWire,
    InputPointerPacketWire, InputPointerPositionWire, InputStatsBrokerArgs, InputStatsWire,
    InputdIpcRequest, InputdIpcResponse, InputdReadCommitArgs, InputdReadHeader,
    NetdIpcRequest, NetdIpcResponse, COMMERCIAL_MAX_INPUTD_OP_DROP_POLICY,
    COMMERCIAL_MAX_INPUTD_OP_EVDEV_TRANSLATE, COMMERCIAL_MAX_INPUTD_OP_INPUT_READER,
    COMMERCIAL_MAX_INPUTD_OP_INPUT_STATS, COMMERCIAL_MAX_INPUTD_OP_LAYOUT_POLICY,
    COMMERCIAL_MAX_PROTOCOL_ABI_VERSION,
    COMMERCIAL_MAX_PROTOCOL_INPUTD, INPUTD_ACCESS_EVDEV, INPUTD_ACCESS_NATIVE,
    INPUTD_INGEST_MAX_EVENTS, INPUTD_INGRESS_FLAG_DVM_SOURCE, INPUTD_INGRESS_FLAG_RESET_STATE,
    INPUTD_INGRESS_KIND_DVM_LINUX_KEY, INPUTD_INGRESS_KIND_POINTER_PACKET,
    INPUTD_INGRESS_KIND_POINTER_POSITION, INPUTD_IPC_ABI_VERSION, INPUTD_READ_HEADER_BYTES,
    INPUTD_IPC_OP_PING, INPUTD_IPC_OP_READ, INPUTD_IPC_OP_STATS,
    INPUTD_READ_FLAG_NONBLOCK, INPUTD_READ_PAYLOAD_CAPACITY, IPC_MAX_INLINE_BYTES,
    IPC_SERVICE_INPUTD, IPC_SERVICE_NETD, NETD_DVM_SESSION_GRANT,
    NETD_DVM_SESSION_REVOKE, NETD_IPC_ABI_VERSION, NETD_IPC_OP_DVM_SESSION,
    NETD_IPC_REQUEST_HEADER_SIZE, SYS_RUSTOS_INPUT_INGEST_BROKER,
    SYS_RUSTOS_INPUT_STATS_BROKER, SYS_RUSTOS_INPUT_WAIT_BROKER,
};
#[cfg(not(test))]
use rustos_user_abi::syscall::{
    WaitSetSignalBrokerArgs, SYS_RUSTOS_WAITSET_SIGNAL_BROKER, WAITSET_ABI_VERSION,
    WAITSET_INPUT_EVDEV_OBJECT_ID, WAITSET_INPUT_NATIVE_OBJECT_ID, WAITSET_PROVIDER_INPUTD,
    WAITSET_SIGNAL_FLAG_READY,
};

// The DVM ingestion worker waits on the MSI-X-published ring and transfers
// bounded batches into this user-space queue independently of app reads. App
// requests still own reader authorization and event serialization; no polling
// client is allowed to become the liveness dependency for transport progress.
const INPUTD_QUEUE_MAX_EVENTS: usize = 4096;
static REPLY_FAILURE_DIAGNOSTICS: rustos_svc_runtime::ipc::ReplyFailureDiagnostics =
    rustos_svc_runtime::ipc::ReplyFailureDiagnostics::new();
const INPUTD_MAX_NATIVE_READ_BYTES: u64 = input_evdev::MAX_NATIVE_READ_BYTES as u64;
const INPUTD_MAX_EVDEV_READ_BYTES: u64 = input_evdev::MAX_EVDEV_READ_BYTES as u64;
struct InputQueue {
    events: VecDeque<input_evdev::InputEvent>,
    // Remaining evdev records from one native event on a short read.
    evdev_tail: VecDeque<input_evdev::LinuxInputEvent>,
    dvm_keyboard: KeyboardDriver,
    dvm_keyboard_observed: bool,
    dvm_pointer_observed: bool,
    dropped_discrete: u64,
    dropped_lossy: u64,
    dvm_pointer_buttons: u8,
    published_pointer_buttons: u8,
    readiness_generation: u64,
}

impl Default for InputQueue {
    fn default() -> Self {
        Self {
            events: VecDeque::new(),
            evdev_tail: VecDeque::new(),
            dvm_keyboard: KeyboardDriver::default(),
            dvm_keyboard_observed: false,
            dvm_pointer_observed: false,
            dropped_discrete: 0,
            dropped_lossy: 0,
            dvm_pointer_buttons: 0,
            published_pointer_buttons: 0,
            readiness_generation: 1,
        }
    }
}

type SharedInputQueueState = queue_handoff::QueueHandoff<InputQueue>;

type SharedInputQueue = Arc<SharedInputQueueState>;

#[derive(Default)]
struct DvmIngressLogState {
    keyboard: AtomicBool,
    pointer: AtomicBool,
}

impl DvmIngressLogState {
    fn claim(&self, keyboard: bool, pointer: bool) -> (bool, bool) {
        // ORDERING: these flags only elect the first log line per stream; no data rides
        // on them, and the AcqRel swap is atomic, so exactly one caller sees `false`.
        (
            keyboard && !self.keyboard.swap(true, Ordering::AcqRel),
            pointer && !self.pointer.swap(true, Ordering::AcqRel),
        )
    }
}

struct InputQueueGuard<'a> {
    inner: Option<MutexGuard<'a, InputQueue>>,
    before: [bool; 2],
}

impl<'a> InputQueueGuard<'a> {
    fn new(inner: MutexGuard<'a, InputQueue>) -> Self {
        let before = inner.levels();
        Self { inner: Some(inner), before }
    }
}

impl std::ops::Deref for InputQueueGuard<'_> {
    type Target = InputQueue;

    fn deref(&self) -> &InputQueue { self.inner.as_deref().unwrap() }
}

impl std::ops::DerefMut for InputQueueGuard<'_> {
    fn deref_mut(&mut self) -> &mut InputQueue { self.inner.as_deref_mut().unwrap() }
}

impl Drop for InputQueueGuard<'_> {
    fn drop(&mut self) {
        let mut queue = self.inner.take().unwrap();
        let after = queue.levels();
        if self.before == after { return; }
        queue.readiness_generation = queue.readiness_generation.checked_add(1)
            .expect("inputd readiness generation exhausted");
        let generation = queue.readiness_generation;
        // Wait-set wake fan-out must not hold the policy queue lock. The
        // broker refuses out-of-order local generations for each access ABI.
        drop(queue);
        publish_readiness(generation, self.before, after);
    }
}

fn lock_input_queue(queue: &SharedInputQueue) -> InputQueueGuard<'_> {
    InputQueueGuard::new(queue.reader().unwrap_or_else(|| {
        debug_line("inputd: input queue reader synchronization failed");
        std::process::exit(134);
    }))
}

fn lock_input_queue_for_ingestion(queue: &SharedInputQueue) -> InputQueueGuard<'_> {
    InputQueueGuard::new(queue.ingress().unwrap_or_else(|| {
        debug_line("inputd: input queue ingress synchronization failed");
        std::process::exit(134);
    }))
}

impl InputQueue {
    fn len(&self) -> usize {
        self.events.len()
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    fn push(&mut self, event: input_evdev::InputEvent) {
        if let Some(back) = self.events.back_mut() {
            if can_coalesce(*back, event) {
                merge_coalesced_event(back, event);
                return;
            }
        }
        if !self.make_room_for(event) {
            return;
        }
        // Readiness is published once from the enclosing queue transaction.
        self.events.push_back(event);
    }

    /// Overflow policy for a full queue. Returns whether `event` may be queued.
    ///
    /// Events are shed in order of how little state they carry: pointer
    /// motion/position samples, key repeats, scroll deltas, then key/button
    /// *presses*. A release is never shed while it is the only record that a
    /// key/button went up: losing it leaves the consumer with a stuck-down
    /// key, whereas a lost press leaves at worst a release for an input the
    /// consumer never saw go down, which every consumer treats as a no-op.
    /// The only releases ever removed are an older duplicate of the same
    /// (kind, code) when the queue holds nothing but releases; with no press in
    /// the queue between them, the later release carries the same state.
    ///
    /// The common (not full) path is O(1) and allocation-free; the single scan
    /// below runs only once the queue is full.
    fn make_room_for(&mut self, event: input_evdev::InputEvent) -> bool {
        if self.events.len() < INPUTD_QUEUE_MAX_EVENTS {
            return true;
        }
        let incoming = overflow_class(event);
        let mut victims: [Option<usize>; 5] = [None; 5];
        for (index, queued) in self.events.iter().enumerate() {
            let class = overflow_class(*queued);
            let slot = &mut victims[class as usize];
            if slot.is_none() {
                *slot = Some(index);
            }
            if class == OverflowClass::Position {
                // Nothing is cheaper to evict; this is already the oldest
                // sample of the globally first eviction class.
                break;
            }
        }
        // Only evict something strictly cheaper than, or as cheap as, the
        // incoming event (a press may evict an older press); otherwise the
        // incoming event itself is the cheapest to lose.
        for class in OverflowClass::EVICTION_ORDER {
            if class > incoming.min(OverflowClass::Press) {
                break;
            }
            if let Some(index) = victims[class as usize] {
                let _ = self.events.remove(index);
                self.count_dropped(class);
                return true;
            }
        }
        if incoming == OverflowClass::Release {
            if let Some(index) = self.oldest_duplicate_release(event) {
                let _ = self.events.remove(index);
                self.count_dropped(OverflowClass::Release);
                return true;
            }
            // Unreachable in practice: more queued releases than distinct
            // (kind, code) pairs implies a duplicate. Keep the newest edge.
            let _ = self.events.pop_front();
            self.count_dropped(OverflowClass::Release);
            return true;
        }
        self.count_dropped(incoming);
        false
    }

    fn count_dropped(&mut self, class: OverflowClass) {
        match class {
            OverflowClass::Press | OverflowClass::Release => {
                self.dropped_discrete = self.dropped_discrete.saturating_add(1);
            }
            _ => self.dropped_lossy = self.dropped_lossy.saturating_add(1),
        }
    }

    /// Index of the oldest release that a later release of the same
    /// (kind, code) supersedes. Only called when the queue is full of releases.
    fn oldest_duplicate_release(&self, incoming: input_evdev::InputEvent) -> Option<usize> {
        let mut last: std::collections::HashMap<(u16, u32), usize> =
            std::collections::HashMap::new();
        // The incoming release supersedes any queued release of its own key.
        if let Some(index) = self.events.iter().position(|queued| {
            overflow_class(*queued) == OverflowClass::Release
                && (queued.kind, queued.code) == (incoming.kind, incoming.code)
        }) {
            return Some(index);
        }
        let mut oldest: Option<usize> = None;
        for (index, queued) in self.events.iter().enumerate() {
            if overflow_class(*queued) != OverflowClass::Release {
                continue;
            }
            if let Some(previous) = last.insert((queued.kind, queued.code), index) {
                oldest = Some(oldest.map_or(previous, |best| best.min(previous)));
            }
        }
        oldest
    }

    #[cfg(test)]
    fn pop_front(&mut self) -> Option<input_evdev::InputEvent> {
        self.events.pop_front()
    }

    fn consume_prefix(&mut self, count: usize) {
        if count == 0 {
            return;
        }
        drop(self.events.drain(..count));
    }

    fn levels(&self) -> [bool; 2] {
        let native = !self.events.is_empty();
        [native, native || !self.evdev_tail.is_empty()]
    }

    /// Translate a Linux `EV_KEY` value from the DVM only in ring 3.  This
    /// keeps layout, modifiers, lock state, and printable text in ring 3
    /// instead of leaking Linux codes into apps.
    fn push_dvm_linux_key(&mut self, linux_code: u32, action: u16) {
        let Some(code) = input_evdev::linux_key_code_to_rustos(linux_code) else {
            return;
        };
        let released = match action {
            input_evdev::INPUT_ACTION_PRESSED | input_evdev::INPUT_ACTION_REPEATED => false,
            input_evdev::INPUT_ACTION_RELEASED => true,
            _ => return,
        };
        self.dvm_keyboard_observed = true;
        self.dvm_keyboard.inject_key_transition(code, released);
        while let Some(event) = self.dvm_keyboard.pop_event() {
            self.push_keyboard_driver_event(event);
        }
    }

    fn reset_dvm_input(&mut self) {
        self.dvm_keyboard.reset_provider_state();
        while let Some(event) = self.dvm_keyboard.pop_event() {
            self.push_keyboard_driver_event(event);
        }
        self.dvm_pointer_buttons = 0;
        self.publish_pointer_button_edges();
    }

    fn push_pointer_motion_and_scroll(&mut self, packet: InputPointerPacketWire) {
        if packet.dx != 0 || packet.dy != 0 {
            self.push(input_evdev::InputEvent {
                kind: input_evdev::INPUT_KIND_POINTER_MOTION,
                action: input_evdev::INPUT_ACTION_NONE,
                code: 0,
                value0: packet.dx as i32,
                value1: packet.dy as i32,
                modifiers: 0,
                text: 0,
            });
        }
        if packet.wheel_vertical != 0 || packet.wheel_horizontal != 0 {
            self.push(input_evdev::InputEvent {
                kind: input_evdev::INPUT_KIND_POINTER_SCROLL,
                action: input_evdev::INPUT_ACTION_NONE,
                code: 0,
                value0: packet.wheel_vertical as i32,
                value1: packet.wheel_horizontal as i32,
                modifiers: 0,
                text: 0,
            });
        }
    }

    fn push_dvm_pointer_packet(&mut self, packet: InputPointerPacketWire) {
        if packet.dx != 0
            || packet.dy != 0
            || packet.wheel_vertical != 0
            || packet.wheel_horizontal != 0
            || packet.buttons != self.dvm_pointer_buttons
        {
            self.dvm_pointer_observed = true;
        }
        self.push_pointer_motion_and_scroll(packet);
        self.dvm_pointer_buttons = packet.buttons;
        self.publish_pointer_button_edges();
    }

    fn push_dvm_pointer_position(&mut self, position: InputPointerPositionWire) {
        if position.x < 0 || position.y < 0 {
            return;
        }
        // The wire decoder admitted device coordinates, not desktop geometry.
        // Queue the position before any scroll/buttons. Only the compositor
        // knows if the current output can consume the position.
        self.push(input_evdev::InputEvent {
            kind: input_evdev::INPUT_KIND_POINTER_POSITION,
            action: input_evdev::INPUT_ACTION_NONE,
            code: 0,
            value0: position.x,
            value1: position.y,
            modifiers: 0,
            text: 0,
        });
        if position.wheel_vertical != 0 || position.wheel_horizontal != 0 {
            self.push(input_evdev::InputEvent {
                kind: input_evdev::INPUT_KIND_POINTER_SCROLL,
                action: input_evdev::INPUT_ACTION_NONE,
                code: 0,
                value0: position.wheel_vertical as i32,
                value1: position.wheel_horizontal as i32,
                modifiers: 0,
                text: 0,
            });
        }
        self.dvm_pointer_observed = true;
        self.dvm_pointer_buttons = position.buttons;
        self.publish_pointer_button_edges();
    }

    /// Return the first accepted DVM keyboard/pointer observations since the
    /// previous poll. These markers are intentionally one-shot diagnostics:
    /// they prove the end-to-end ingress route without turning normal input
    /// into a per-event logging channel.
    fn take_dvm_ingress_observations(&mut self) -> (bool, bool) {
        let keyboard = std::mem::take(&mut self.dvm_keyboard_observed);
        let pointer = std::mem::take(&mut self.dvm_pointer_observed);
        (keyboard, pointer)
    }

    fn push_keyboard_driver_event(&mut self, event: KeyboardEvent) {
        self.push(input_evdev::InputEvent {
            kind: input_evdev::INPUT_KIND_KEYBOARD,
            action: keyboard_action_to_inputd(event.action),
            code: event.code as u32,
            value0: 0,
            value1: 0,
            modifiers: event.modifiers.bits() as u32,
            text: event.text.unwrap_or(0) as u32,
        });
    }

    fn publish_pointer_button_edges(&mut self) {
        let current = self.dvm_pointer_buttons;
        let previous = self.published_pointer_buttons;
        self.published_pointer_buttons = current;
        self.push_pointer_button_edge(previous, current, input_evdev::POINTER_BUTTON_LEFT as u8);
        self.push_pointer_button_edge(previous, current, input_evdev::POINTER_BUTTON_RIGHT as u8);
        self.push_pointer_button_edge(previous, current, input_evdev::POINTER_BUTTON_MIDDLE as u8);
        self.push_pointer_button_edge(previous, current, input_evdev::POINTER_BUTTON_X1 as u8);
        self.push_pointer_button_edge(previous, current, input_evdev::POINTER_BUTTON_X2 as u8);
    }

    fn push_pointer_button_edge(&mut self, previous: u8, current: u8, button_mask: u8) {
        let was_pressed = previous & button_mask != 0;
        let is_pressed = current & button_mask != 0;
        if was_pressed == is_pressed {
            return;
        }
        self.push(input_evdev::InputEvent {
            kind: input_evdev::INPUT_KIND_POINTER_BUTTON,
            action: if is_pressed {
                input_evdev::INPUT_ACTION_PRESSED
            } else {
                input_evdev::INPUT_ACTION_RELEASED
            },
            code: button_mask as u32,
            value0: 0,
            value1: 0,
            modifiers: 0,
            text: 0,
        });
    }
}

fn can_coalesce(existing: input_evdev::InputEvent, next: input_evdev::InputEvent) -> bool {
    if existing.kind != next.kind
        || existing.action != next.action
        || existing.code != next.code
        || existing.modifiers != next.modifiers
        || existing.text != next.text
    {
        return false;
    }
    // A relative reversal must reach the compositor in order: clamping after
    // each movement at a display edge is not equivalent to clamping their sum.
    // Absolute samples may be outside the current output; do not let a later
    // invalid coordinate erase an earlier valid coordinate before validation.
    match existing.kind {
        input_evdev::INPUT_KIND_POINTER_MOTION => {
            same_motion_direction(existing.value0, next.value0)
                && same_motion_direction(existing.value1, next.value1)
        }
        input_evdev::INPUT_KIND_POINTER_POSITION => {
            existing.value0 == next.value0 && existing.value1 == next.value1
        }
        input_evdev::INPUT_KIND_POINTER_SCROLL => true,
        _ => false,
    }
}

fn same_motion_direction(left: i32, right: i32) -> bool {
    left == 0 || right == 0 || (left > 0) == (right > 0)
}

/// How expendable an event is when the queue overflows; lower is shed first.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum OverflowClass {
    Position = 0,
    Repeat = 1,
    Scroll = 2,
    Press = 3,
    Release = 4,
}

impl OverflowClass {
    const EVICTION_ORDER: [OverflowClass; 4] = [
        OverflowClass::Position,
        OverflowClass::Repeat,
        OverflowClass::Scroll,
        OverflowClass::Press,
    ];
}

fn overflow_class(event: input_evdev::InputEvent) -> OverflowClass {
    match (event.kind, event.action) {
        (input_evdev::INPUT_KIND_POINTER_MOTION | input_evdev::INPUT_KIND_POINTER_POSITION, _) => {
            OverflowClass::Position
        }
        (input_evdev::INPUT_KIND_POINTER_SCROLL, _) => OverflowClass::Scroll,
        (_, input_evdev::INPUT_ACTION_REPEATED) => OverflowClass::Repeat,
        (_, input_evdev::INPUT_ACTION_RELEASED) => OverflowClass::Release,
        _ => OverflowClass::Press,
    }
}

fn merge_coalesced_event(existing: &mut input_evdev::InputEvent, next: input_evdev::InputEvent) {
    if existing.kind != input_evdev::INPUT_KIND_POINTER_POSITION {
        existing.value0 = existing.value0.saturating_add(next.value0);
        existing.value1 = existing.value1.saturating_add(next.value1);
    }
}

fn keyboard_action_to_inputd(action: KeyAction) -> u16 {
    match action {
        KeyAction::Pressed => input_evdev::INPUT_ACTION_PRESSED,
        KeyAction::Released => input_evdev::INPUT_ACTION_RELEASED,
        KeyAction::Repeated => input_evdev::INPUT_ACTION_REPEATED,
    }
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
mod tests {
    #[test]
    fn wait_broker_errnos_never_become_a_retry_loop() {
        use super::{dvm_wait_outcome, DvmWaitOutcome};
        assert_eq!(dvm_wait_outcome(libc::EINTR), DvmWaitOutcome::Continue);
        assert_eq!(dvm_wait_outcome(libc::ETIMEDOUT), DvmWaitOutcome::Expired);
        // ENODEV (sticky refusal) and EBUSY no longer mean "sleep and retry".
        for errno in [libc::ENODEV, libc::EBUSY, libc::EPERM, libc::EINVAL] {
            assert_eq!(dvm_wait_outcome(errno), DvmWaitOutcome::Refused);
        }
    }

    #[test]
    fn admission_budget_runs_from_the_first_wait_and_expires_at_zero() {
        use super::{dvm_admission_remaining_ns, DVM_ADMISSION_TIMEOUT_NS};
        assert_eq!(dvm_admission_remaining_ns(1_000, 1_000), DVM_ADMISSION_TIMEOUT_NS);
        assert_eq!(
            dvm_admission_remaining_ns(1_000, 1_000 + DVM_ADMISSION_TIMEOUT_NS - 1),
            1
        );
        assert_eq!(dvm_admission_remaining_ns(1_000, 1_000 + DVM_ADMISSION_TIMEOUT_NS), 0);
        assert_eq!(dvm_admission_remaining_ns(5_000, 1_000), DVM_ADMISSION_TIMEOUT_NS);
    }

    #[test]
    fn wait_loop_has_no_sleep_or_backoff_between_broker_calls() {
        let source = include_str!("main.rs");
        let start = source.rfind("fn wait_for_dvm_ingress").unwrap();
        let end = source[start..].find("fn log_dvm_ingress_observations").unwrap();
        let body = &source[start..start + end];
        assert!(!body.contains("thread::sleep"));
        assert!(!body.contains("BACKOFF"));
    }

    use super::{
        apply_dvm_ingress_wire, ingest_batch_needs_immediate_retry, lock_input_queue,
        validate_commercial_request, DvmIngressLogState,
        InputQueue, SharedInputQueueState, INPUTD_INGEST_MAX_EVENTS,
    };
    use crate::dvm_session_sync;
    use rustos_user_abi::syscall::{
        CommercialMaxProtocolRequest, InputIngressWire, InputPointerPacketWire,
        InputPointerPositionWire, COMMERCIAL_MAX_INPUTD_OP_INPUT_READER,
        COMMERCIAL_MAX_PROTOCOL_INPUTD, INPUTD_ACCESS_NATIVE, INPUTD_INGRESS_FLAG_DVM_SOURCE,
        INPUTD_INGRESS_FLAG_RESET_STATE, INPUTD_INGRESS_KIND_DVM_LINUX_KEY,
    };
    use std::sync::{mpsc, Arc};
    use std::time::Duration;

    #[test]
    fn netd_dvm_session_request_uses_one_nonzero_transaction_end() {
        let deadline = rustos_user_abi::deadline::AbsoluteDeadline::after(2_000_000, 80_000_000);
        let (request, waiter_ms) = super::netd_dvm_session_request_with_deadline(
            7,
            rustos_user_abi::syscall::NETD_DVM_SESSION_GRANT,
            41,
            43,
            deadline,
            42_000_000,
        )
        .expect("deadline still has budget");

        assert_eq!(request.deadline_ns, deadline.end_ns());
        assert_eq!(request.operation_lo, deadline.end_ns());
        assert_ne!(request.deadline_ns, 0);
        assert_eq!(waiter_ms, 40);
        let (retry, retry_waiter_ms) = super::netd_dvm_session_request_with_deadline(
            7,
            rustos_user_abi::syscall::NETD_DVM_SESSION_GRANT,
            41,
            43,
            deadline,
            81_999_999,
        )
        .expect("the final nanosecond rounds up to one bounded millisecond");
        assert_eq!(retry, request);
        assert_eq!(retry_waiter_ms, 1);
        assert_eq!(
            super::netd_dvm_session_request_with_deadline(
                7,
                rustos_user_abi::syscall::NETD_DVM_SESSION_GRANT,
                41,
                43,
                deadline,
                deadline.end_ns(),
            ),
            Err(libc::ETIMEDOUT)
        );

        let transaction = rustos_user_abi::deadline::AbsoluteDeadline::after(0, 5_000_000_000);
        let (request, call_cap_ms) = super::netd_dvm_session_request_with_deadline(
            7,
            rustos_user_abi::syscall::NETD_DVM_SESSION_GRANT,
            41,
            43,
            transaction,
            0,
        )
        .expect("five-second transaction is live");
        assert_eq!(request.deadline_ns, transaction.end_ns());
        assert_eq!(call_cap_ms, dvm_session_sync::CALL_DEADLINE_MS);
        assert!(
            u64::from(call_cap_ms).saturating_mul(rustos_user_abi::deadline::NANOS_PER_MILLI)
                < transaction.end_ns(),
            "interactive call cap must not replace the immutable transaction end"
        );
    }

    fn pointer_motion(dx: i32, dy: i32) -> input_evdev::InputEvent {
        input_evdev::InputEvent {
            kind: input_evdev::INPUT_KIND_POINTER_MOTION,
            action: input_evdev::INPUT_ACTION_NONE,
            code: 0,
            value0: dx,
            value1: dy,
            modifiers: 0,
            text: 0,
        }
    }

    #[test]
    fn ingestion_handoff_prevents_hot_reader_mutex_barging() {
        let queue = Arc::new(SharedInputQueueState::new());
        let held = queue.reader().unwrap();
        let (tx, rx) = mpsc::channel();
        let (announced, announcement) = mpsc::channel();

        let ingestion_queue = Arc::clone(&queue);
        let ingestion_tx = tx.clone();
        let ingestion = std::thread::spawn(move || {
            let _guard = ingestion_queue.ingress_with(|| announced.send(()).unwrap()).unwrap();
            ingestion_tx.send("ingestion").unwrap();
        });
        announcement.recv_timeout(Duration::from_secs(1))
            .expect("ingestion did not declare handoff");

        let reader_queue = Arc::clone(&queue);
        let reader = std::thread::spawn(move || {
            let _guard = lock_input_queue(&reader_queue);
            tx.send("reader").unwrap();
        });
        drop(held);

        assert_eq!(
            rx.recv_timeout(Duration::from_secs(1)).unwrap(),
            "ingestion"
        );
        assert_eq!(rx.recv_timeout(Duration::from_secs(1)).unwrap(), "reader");
        ingestion.join().unwrap();
        reader.join().unwrap();
    }

    fn pointer_position(x: i32, y: i32) -> input_evdev::InputEvent {
        input_evdev::InputEvent {
            kind: input_evdev::INPUT_KIND_POINTER_POSITION,
            action: input_evdev::INPUT_ACTION_NONE,
            code: 0,
            value0: x,
            value1: y,
            modifiers: 0,
            text: 0,
        }
    }

    #[test]
    fn readiness_generation_closes_empty_queue_lost_wake_window() {
        let queue = Arc::new(SharedInputQueueState::new());
        let initial = lock_input_queue(&queue).readiness_generation;
        lock_input_queue(&queue).push(pointer_motion(1, 0));
        assert_eq!(lock_input_queue(&queue).readiness_generation, initial + 1);
        lock_input_queue(&queue).push(pointer_motion(2, 0));
        assert_eq!(lock_input_queue(&queue).readiness_generation, initial + 1);
        assert!(lock_input_queue(&queue).pop_front().is_some());
        assert_eq!(lock_input_queue(&queue).readiness_generation, initial + 2);
    }

    fn pointer_packet(buttons: u8, dx: i16, dy: i16) -> InputPointerPacketWire {
        InputPointerPacketWire {
            buttons,
            reserved0: [0; 3],
            dx,
            dy,
            wheel_vertical: 0,
            wheel_horizontal: 0,
        }
    }

    #[test]
    fn inputd_queue_coalesces_pointer_motion_samples() {
        let mut queue = InputQueue::default();
        queue.push(pointer_motion(3, -2));
        queue.push(pointer_motion(4, -6));

        assert_eq!(queue.len(), 1);
        let event = queue.pop_front().unwrap();
        assert_eq!(event.value0, 7);
        assert_eq!(event.value1, -8);
    }

    #[test]
    fn inputd_keeps_relative_reversals_on_either_axis() {
        let mut queue = InputQueue::default();
        for (dx, dy) in [(20, 0), (-20, 2), (-1, -2)] {
            queue.push(pointer_motion(dx, dy));
        }
        for (dx, dy) in [(20, 0), (-20, 2), (-1, -2)] {
            let event = queue.pop_front().unwrap();
            assert_eq!((event.value0, event.value1), (dx, dy));
        }
        assert!(queue.is_empty());
    }

    fn assert_pointer_position(event: input_evdev::InputEvent, x: i32, y: i32) {
        assert_eq!(event.kind, input_evdev::INPUT_KIND_POINTER_POSITION);
        assert_eq!((event.value0, event.value1), (x, y));
    }

    #[test]
    fn inputd_keeps_distinct_absolute_samples_for_desktop_validation() {
        let mut queue = InputQueue::default();
        queue.push(pointer_position(10, 20));
        queue.push(pointer_position(10, 20));
        queue.push(pointer_position(30, 40));

        assert_eq!(queue.len(), 2);
        assert_pointer_position(queue.pop_front().unwrap(), 10, 20);
        assert_pointer_position(queue.pop_front().unwrap(), 30, 40);
    }

    #[test]
    fn device_coordinates_do_not_consume_button_or_wheel_edges() {
        let mut queue = InputQueue::default();
        let position = InputPointerPositionWire {
            x: 1600,
            y: 900,
            buttons: input_evdev::POINTER_BUTTON_LEFT as u8,
            ..InputPointerPositionWire::default()
        };
        queue.push_dvm_pointer_position(position);
        assert_pointer_position(queue.pop_front().unwrap(), 1600, 900);
        assert_eq!(queue.pop_front().unwrap().action, input_evdev::INPUT_ACTION_PRESSED);

        queue.push_dvm_pointer_position(InputPointerPositionWire {
            buttons: 0,
            wheel_vertical: -1,
            ..position
        });
        assert_pointer_position(queue.pop_front().unwrap(), 1600, 900);
        let wheel = queue.pop_front().unwrap();
        assert_eq!(wheel.kind, input_evdev::INPUT_KIND_POINTER_SCROLL);
        assert_eq!(wheel.value0, -1);
        let release = queue.pop_front().unwrap();
        assert_eq!(release.kind, input_evdev::INPUT_KIND_POINTER_BUTTON);
        assert_eq!(release.action, input_evdev::INPUT_ACTION_RELEASED);
        assert_eq!(release.code, input_evdev::POINTER_BUTTON_LEFT);
        assert!(queue.is_empty());
    }

    #[test]
    fn inputd_queue_preserves_pointer_button_edges_between_positions() {
        let mut queue = InputQueue::default();
        queue.push(pointer_position(10, 20));
        queue.push_dvm_pointer_packet(pointer_packet(1, 0, 0));
        queue.push(pointer_position(30, 40));

        assert_eq!(queue.len(), 3);
        assert_eq!(
            queue.pop_front().unwrap().kind,
            input_evdev::INPUT_KIND_POINTER_POSITION
        );
        let button = queue.pop_front().unwrap();
        assert_eq!(button.kind, input_evdev::INPUT_KIND_POINTER_BUTTON);
        assert_eq!(button.action, input_evdev::INPUT_ACTION_PRESSED);
        let position = queue.pop_front().unwrap();
        assert_eq!(position.kind, input_evdev::INPUT_KIND_POINTER_POSITION);
        assert_eq!(position.value0, 30);
        assert_eq!(position.value1, 40);
    }

    #[test]
    fn inputd_queue_overflow_drops_lossy_pointer_samples_before_button_edges() {
        let mut queue = InputQueue::default();
        for index in 0..super::INPUTD_QUEUE_MAX_EVENTS {
            queue
                .events
                .push_back(pointer_position(index as i32, index as i32));
        }

        queue.push_dvm_pointer_packet(pointer_packet(1, 0, 0));

        assert_eq!(queue.len(), super::INPUTD_QUEUE_MAX_EVENTS);
        assert_eq!(queue.dropped_lossy, 1);
        assert_eq!(queue.dropped_discrete, 0);
        assert!(queue.events.iter().any(|event| {
            event.kind == input_evdev::INPUT_KIND_POINTER_BUTTON
                && event.action == input_evdev::INPUT_ACTION_PRESSED
        }));
    }

    #[test]
    fn overflow_never_drops_release_while_press_or_lossy_exist() {
        use input_evdev::*;
        let key = |code: u32, action: u16| InputEvent {
            kind: INPUT_KIND_KEYBOARD,
            action,
            code,
            value0: 0,
            value1: 0,
            modifiers: 0,
            text: 0,
        };
        let mut queue = InputQueue::default();
        queue.events.push_back(key(5, INPUT_ACTION_PRESSED));
        queue.events.push_back(key(5, INPUT_ACTION_RELEASED));
        for code in 0..super::INPUTD_QUEUE_MAX_EVENTS as u32 - 2 {
            queue.events.push_back(key(100 + code % 120, INPUT_ACTION_RELEASED));
        }
        // Full of releases plus one press: a new release evicts the old press.
        queue.push(key(9, INPUT_ACTION_RELEASED));
        assert_eq!(queue.len(), super::INPUTD_QUEUE_MAX_EVENTS);
        assert!(queue.events.iter().all(|e| e.action == INPUT_ACTION_RELEASED));
        assert!(queue.events.iter().any(|e| e.code == 9));
        assert_eq!(queue.dropped_discrete, 1);
        // Only releases left: a new press is shed, never a release.
        queue.push(key(7, INPUT_ACTION_PRESSED));
        assert!(queue.events.iter().all(|e| e.action == INPUT_ACTION_RELEASED));
        assert_eq!(queue.dropped_discrete, 2);
        // A new release replaces an older duplicate release only.
        queue.push(key(9, INPUT_ACTION_RELEASED));
        assert_eq!(queue.events.iter().filter(|e| e.code == 9).count(), 1);
        assert_eq!(queue.dropped_discrete, 3);
    }

    #[test]
    fn overflow_sheds_repeat_and_scroll_before_discrete() {
        use input_evdev::*;
        let mk = |kind, action, code| InputEvent {
            kind,
            action,
            code,
            value0: 1,
            value1: 0,
            modifiers: 0,
            text: 0,
        };
        let mut queue = InputQueue::default();
        queue.events.push_back(mk(INPUT_KIND_KEYBOARD, INPUT_ACTION_REPEATED, 4));
        queue.events.push_back(mk(INPUT_KIND_POINTER_SCROLL, INPUT_ACTION_NONE, 0));
        while queue.events.len() < super::INPUTD_QUEUE_MAX_EVENTS {
            queue
                .events
                .push_back(mk(INPUT_KIND_KEYBOARD, INPUT_ACTION_RELEASED, 4));
        }
        queue.push(mk(INPUT_KIND_KEYBOARD, INPUT_ACTION_RELEASED, 6));
        assert!(!queue.events.iter().any(|e| e.action == INPUT_ACTION_REPEATED));
        assert_eq!(queue.dropped_lossy, 1);
        queue.push(mk(INPUT_KIND_KEYBOARD, INPUT_ACTION_RELEASED, 7));
        assert!(!queue.events.iter().any(|e| e.kind == INPUT_KIND_POINTER_SCROLL));
        assert_eq!(queue.dropped_discrete, 0);
        // A repeat or scroll arriving at an all-discrete full queue is shed itself.
        queue.push(mk(INPUT_KIND_KEYBOARD, INPUT_ACTION_REPEATED, 4));
        queue.push(mk(INPUT_KIND_POINTER_SCROLL, INPUT_ACTION_NONE, 0));
        assert_eq!(queue.len(), super::INPUTD_QUEUE_MAX_EVENTS);
        assert_eq!(queue.dropped_lossy, 4);
    }

    #[test]
    fn evdev_read_skips_unmappable_events_instead_of_reporting_no_data() {
        use input_evdev::*;
        let mut queue = InputQueue::default();
        let key = |code: u32, action: u16| InputEvent {
            kind: INPUT_KIND_KEYBOARD,
            action,
            code,
            value0: 0,
            value1: 0,
            modifiers: 0,
            text: 0,
        };
        queue.push(key(0xFFFF_0000, INPUT_ACTION_PRESSED));
        let mut payload = [0u8; super::INPUTD_READ_PAYLOAD_CAPACITY];
        let want = 3 * std::mem::size_of::<LinuxInputEvent>();
        // Only an unmappable event queued: consumed, nothing to report.
        assert_eq!(super::fill_evdev_payload(&mut queue, &mut payload, want), Ok(0));
        assert!(queue.is_empty());
        // A leading unmappable event does not hide the mappable one behind it.
        queue.push(key(0xFFFF_0000, INPUT_ACTION_PRESSED));
        queue.push(key(KeyCode::A as u32, INPUT_ACTION_PRESSED));
        let n = super::fill_evdev_payload(&mut queue, &mut payload, want).unwrap();
        assert_eq!(n, 2 * std::mem::size_of::<LinuxInputEvent>());
        assert!(queue.is_empty());
    }

    #[test]
    fn rejected_read_copyout_preserves_native_prefix_and_evdev_suffix() {
        use input_evdev::*;
        let mut queue = InputQueue::default();
        let mut payload = [0; super::INPUTD_READ_PAYLOAD_CAPACITY];
        let motion = pointer_motion(3, -7);
        queue.push(motion);
        let native_request = super::InputdIpcRequest {
            access: super::INPUTD_ACCESS_NATIVE,
            requested_len: size_of::<InputEvent>() as u64,
            ..Default::default()
        };
        assert_eq!(super::dispatch_read(&native_request, &mut queue, &mut payload, |_, bytes| {
            let got = super::read_unaligned::<InputEvent>(bytes);
            assert_eq!((got.kind, got.value0, got.value1), (motion.kind, motion.value0, motion.value1));
            Err(libc::EFAULT)
        }), Err(libc::EFAULT));
        assert_eq!(queue.events.len(), 1);
        let got = queue.events.front().unwrap();
        assert_eq!((got.kind, got.value0, got.value1), (motion.kind, motion.value0, motion.value1));
        assert!(queue.evdev_tail.is_empty());

        let evdev_request = super::InputdIpcRequest {
            access: super::INPUTD_ACCESS_EVDEV,
            requested_len: size_of::<LinuxInputEvent>() as u64,
            ..Default::default()
        };
        assert_eq!(super::dispatch_read(&evdev_request, &mut queue, &mut payload, |_, _| {
            Err(libc::ETIMEDOUT)
        }), Err(libc::ETIMEDOUT));
        assert_eq!(queue.events.len(), 1);
        let got = queue.events.front().unwrap();
        assert_eq!((got.kind, got.value0, got.value1), (motion.kind, motion.value0, motion.value1));
        assert!(queue.evdev_tail.is_empty());
        assert_eq!(super::dispatch_read(&evdev_request, &mut queue, &mut payload, |_, _| Ok(())),
            Ok(size_of::<LinuxInputEvent>()));
        assert!(queue.events.is_empty());
        let tail = queue.evdev_tail.clone();
        assert!(!tail.is_empty());
        assert_eq!(super::dispatch_read(&evdev_request, &mut queue, &mut payload, |_, bytes| {
            assert_eq!(Some(super::read_unaligned::<LinuxInputEvent>(bytes)), tail.front().copied());
            Err(libc::EFAULT)
        }), Err(libc::EFAULT));
        assert_eq!(queue.evdev_tail, tail);
        assert_eq!(queue.levels(), [false, true]);
    }

    #[test]
    fn single_record_evdev_reads_keep_packet_suffix_readable() {
        use input_evdev::*;
        let queue = Arc::new(SharedInputQueueState::new());
        let mut payload = [0u8; super::INPUTD_READ_PAYLOAD_CAPACITY];
        let record = size_of::<LinuxInputEvent>();
        let motion = pointer_motion(1, 2);
        let mut packet = [LinuxInputEvent::default(); MAX_EVDEV_EVENTS_PER_INPUT_EVENT];
        let count = translate_input_events_to_evdev(&[motion], &mut packet).unwrap();
        lock_input_queue(&queue).push(motion);
        for (index, expected) in packet[..count].iter().enumerate() {
            let mut shared = lock_input_queue(&queue);
            assert_eq!(super::fill_evdev_payload(&mut shared, &mut payload, record - 1), Err(libc::EINVAL));
            assert_eq!(super::fill_evdev_payload(&mut shared, &mut payload, record), Ok(record));
            assert_eq!(super::read_unaligned::<LinuxInputEvent>(&payload[..record]), *expected);
            assert_eq!(shared.levels(), [false, index + 1 < count]);
        }
        assert_eq!(lock_input_queue(&queue).levels(), [false, false]);
    }

    fn wrapped_read_queue() -> InputQueue {
        use input_evdev::*;
        let mut queue = InputQueue::default();
        queue.events = std::collections::VecDeque::with_capacity(8);
        for index in 0..queue.events.capacity() {
            let event = match index % 4 {
                0 => pointer_position(index as i32, 17),
                _ => InputEvent {
                    kind: INPUT_KIND_KEYBOARD,
                    action: if index % 4 == 1 { INPUT_ACTION_PRESSED } else { INPUT_ACTION_RELEASED },
                    code: if index % 4 == 2 { u32::MAX } else { KeyCode::A as u32 },
                    value0: 0,
                    value1: 0,
                    modifiers: index as u32,
                    text: 0,
                },
            };
            queue.events.push_back(event);
        }
        // Move the physical head without making the logical data contiguous.
        for _ in 0..3 {
            let event = queue.events.pop_front().unwrap();
            queue.events.push_back(event);
        }
        assert!(!queue.events.as_slices().1.is_empty());
        queue
    }

    #[test]
    fn native_bulk_read_preserves_wrapped_order_partial_drain_and_padding() {
        let shared = Arc::new(SharedInputQueueState::new());
        *lock_input_queue(&shared) = wrapped_read_queue();
        let mut queue = lock_input_queue(&shared);
        let mut expected = Vec::new();
        for event in &queue.events {
            expected.extend_from_slice(&event.kind.to_ne_bytes());
            expected.extend_from_slice(&event.action.to_ne_bytes());
            expected.extend_from_slice(&event.code.to_ne_bytes());
            expected.extend_from_slice(&event.value0.to_ne_bytes());
            expected.extend_from_slice(&event.value1.to_ne_bytes());
            expected.extend_from_slice(&event.modifiers.to_ne_bytes());
            expected.extend_from_slice(&event.text.to_ne_bytes());
        }
        let event_size = std::mem::size_of::<input_evdev::InputEvent>();
        let first_bytes = (queue.events.as_slices().0.len() + 1) * event_size;
        let mut payload = [0xa5; super::INPUTD_READ_PAYLOAD_CAPACITY];
        let generation = queue.readiness_generation;
        assert_eq!(super::fill_native_payload(&mut queue, &mut payload, first_bytes + 1), Ok(first_bytes));
        assert_eq!(&payload[..first_bytes], &expected[..first_bytes]);
        assert!(payload[first_bytes..].iter().all(|&byte| byte == 0xa5));
        assert_eq!(queue.readiness_generation, generation);
        payload.fill(0xa5);
        let rest = expected.len() - first_bytes;
        assert_eq!(super::fill_native_payload(&mut queue, &mut payload, usize::MAX), Ok(rest));
        assert_eq!(&payload[..rest], &expected[first_bytes..]);
        assert!(payload[rest..].iter().all(|&byte| byte == 0xa5));
        assert!(queue.is_empty());
        drop(queue);
        assert_eq!(lock_input_queue(&shared).readiness_generation, generation + 1);
    }

    #[test]
    fn evdev_bulk_read_matches_contiguous_translation_across_deque_wrap() {
        use input_evdev::*;
        let shared = Arc::new(SharedInputQueueState::new());
        *lock_input_queue(&shared) = wrapped_read_queue();
        let mut queue = lock_input_queue(&shared);
        let input: Vec<_> = queue.events.iter().copied().collect();
        let capacity = input.len() * MAX_EVDEV_EVENTS_PER_INPUT_EVENT;
        let mut expected = vec![LinuxInputEvent::default(); capacity];
        let count = translate_input_events_to_evdev(&input, &mut expected).unwrap();
        let event_size = std::mem::size_of::<LinuxInputEvent>();
        let mut payload = [0xa5; super::INPUTD_READ_PAYLOAD_CAPACITY];
        let generation = queue.readiness_generation;
        let written = super::fill_evdev_payload(&mut queue, &mut payload, capacity * event_size).unwrap();
        assert_eq!(written, count * event_size);
        for (index, expected) in expected[..count].iter().enumerate() {
            let offset = index * event_size;
            assert_eq!(super::read_unaligned::<LinuxInputEvent>(&payload[offset..]), *expected);
        }
        assert!(payload[written..].iter().all(|&byte| byte == 0xa5));
        assert!(queue.is_empty());
        drop(queue);
        assert_eq!(lock_input_queue(&shared).readiness_generation, generation + 1);
    }

    #[test]
    fn inputd_queue_owns_pointer_button_edges_from_raw_reports() {
        let mut queue = InputQueue::default();
        queue.push_dvm_pointer_packet(pointer_packet(1, 7, -3));

        assert_eq!(queue.len(), 2);
        let motion = queue.pop_front().unwrap();
        assert_eq!(motion.kind, input_evdev::INPUT_KIND_POINTER_MOTION);
        assert_eq!(motion.value0, 7);
        assert_eq!(motion.value1, -3);
        let button = queue.pop_front().unwrap();
        assert_eq!(button.kind, input_evdev::INPUT_KIND_POINTER_BUTTON);
        assert_eq!(button.action, input_evdev::INPUT_ACTION_PRESSED);
        assert_eq!(button.code, input_evdev::POINTER_BUTTON_LEFT);

        queue.push_dvm_pointer_packet(pointer_packet(0, 0, 0));
        let release = queue.pop_front().unwrap();
        assert_eq!(release.kind, input_evdev::INPUT_KIND_POINTER_BUTTON);
        assert_eq!(release.action, input_evdev::INPUT_ACTION_RELEASED);
        assert_eq!(release.code, input_evdev::POINTER_BUTTON_LEFT);
    }

    #[test]
    fn inputd_dvm_reset_releases_dvm_keyboard_and_pointer_state() {
        let mut queue = InputQueue::default();
        queue.push_dvm_linux_key(29, input_evdev::INPUT_ACTION_PRESSED);
        queue.push_dvm_linux_key(30, input_evdev::INPUT_ACTION_PRESSED);
        let _ = queue.pop_front();
        let _ = queue.pop_front();
        queue.push_dvm_pointer_packet(pointer_packet(1, 0, 0));
        let press = queue.pop_front().unwrap();
        assert_eq!(press.action, input_evdev::INPUT_ACTION_PRESSED);

        queue.reset_dvm_input();
        let ctrl_release = queue.pop_front().unwrap();
        assert_eq!(ctrl_release.kind, input_evdev::INPUT_KIND_KEYBOARD);
        assert_eq!(ctrl_release.action, input_evdev::INPUT_ACTION_RELEASED);
        assert_eq!(ctrl_release.modifiers, 0);
        let key_release = queue.pop_front().unwrap();
        assert_eq!(key_release.kind, input_evdev::INPUT_KIND_KEYBOARD);
        assert_eq!(key_release.action, input_evdev::INPUT_ACTION_RELEASED);
        let pointer_release = queue.pop_front().unwrap();
        assert_eq!(pointer_release.kind, input_evdev::INPUT_KIND_POINTER_BUTTON);
        assert_eq!(pointer_release.action, input_evdev::INPUT_ACTION_RELEASED);
        assert!(queue.is_empty());
    }

    #[test]
    fn inputd_accepts_the_dvm_reset_barrier_and_rejects_unknown_flags() {
        let mut queue = InputQueue::default();
        queue.push_dvm_linux_key(29, input_evdev::INPUT_ACTION_PRESSED);
        let _ = queue.pop_front();

        let mut reset = InputIngressWire {
            kind: INPUTD_INGRESS_KIND_DVM_LINUX_KEY,
            access: INPUTD_ACCESS_NATIVE,
            flags: INPUTD_INGRESS_FLAG_DVM_SOURCE | INPUTD_INGRESS_FLAG_RESET_STATE,
            ..InputIngressWire::default()
        };
        apply_dvm_ingress_wire(&mut queue, &reset);
        assert_eq!(
            queue.pop_front().unwrap().action,
            input_evdev::INPUT_ACTION_RELEASED
        );

        reset.flags |= 1 << 15;
        apply_dvm_ingress_wire(&mut queue, &reset);
        assert!(queue.is_empty());
    }

    #[test]
    fn dvm_linux_evdev_key_preserves_text_and_modifier_policy() {
        let mut queue = InputQueue::default();
        // Linux KEY_LEFTSHIFT then KEY_A: only inputd translates the Linux
        // codes and computes the printable native event.
        queue.push_dvm_linux_key(42, input_evdev::INPUT_ACTION_PRESSED);
        queue.push_dvm_linux_key(30, input_evdev::INPUT_ACTION_PRESSED);

        let shift = queue.pop_front().unwrap();
        assert_eq!(shift.kind, input_evdev::INPUT_KIND_KEYBOARD);
        assert_eq!(shift.action, input_evdev::INPUT_ACTION_PRESSED);
        assert_ne!(shift.modifiers, 0);

        let a = queue.pop_front().unwrap();
        assert_eq!(a.kind, input_evdev::INPUT_KIND_KEYBOARD);
        assert_eq!(a.action, input_evdev::INPUT_ACTION_PRESSED);
        assert_eq!(a.text, b'A' as u32);
        assert_eq!(queue.take_dvm_ingress_observations(), (true, false));
        assert_eq!(queue.take_dvm_ingress_observations(), (false, false));
    }

    #[test]
    fn dvm_korean_keys_are_not_alt_or_ctrl_and_keep_their_edges() {
        use input_evdev::{INPUT_ACTION_PRESSED, INPUT_ACTION_RELEASED, KeyCode};

        let mut queue = InputQueue::default();
        for (linux, key) in [(122, KeyCode::Hangul), (123, KeyCode::Hanja)] {
            for action in [INPUT_ACTION_PRESSED, INPUT_ACTION_RELEASED] {
                queue.push_dvm_linux_key(linux, action);
                let event = queue.pop_front().unwrap();
                assert_eq!((event.code, event.action), (key as u32, action));
                assert_eq!((event.modifiers, event.text), (0, 0));
            }
        }
    }

    #[test]
    fn dvm_pointer_observation_requires_a_real_packet_change() {
        let mut queue = InputQueue::default();
        queue.push_dvm_pointer_packet(pointer_packet(0, 0, 0));
        assert_eq!(queue.take_dvm_ingress_observations(), (false, false));

        queue.push_dvm_pointer_packet(pointer_packet(1, 3, -2));
        assert_eq!(queue.take_dvm_ingress_observations(), (false, true));
    }

    #[test]
    fn dvm_ingress_lifecycle_markers_are_claimed_once_across_workers() {
        let state = DvmIngressLogState::default();
        assert_eq!(state.claim(true, false), (true, false));
        assert_eq!(state.claim(true, true), (false, true));
        assert_eq!(state.claim(true, true), (false, false));
    }

    #[test]
    fn full_dvm_ingest_batch_retries_without_requiring_another_irq() {
        assert!(!ingest_batch_needs_immediate_retry(0));
        assert!(!ingest_batch_needs_immediate_retry(
            INPUTD_INGEST_MAX_EVENTS - 1
        ));
        assert!(ingest_batch_needs_immediate_retry(INPUTD_INGEST_MAX_EVENTS));
    }

    #[test]
    fn commercial_reader_rejects_noncanonical_access_values() {
        let mut request = CommercialMaxProtocolRequest::default();
        request.header.protocol = COMMERCIAL_MAX_PROTOCOL_INPUTD;
        request.header.op = COMMERCIAL_MAX_INPUTD_OP_INPUT_READER;
        request.arg0 = u64::from(INPUTD_ACCESS_NATIVE);
        assert_eq!(validate_commercial_request(&request), Ok(()));

        request.arg0 |= 1_u64 << 32;
        assert_eq!(validate_commercial_request(&request), Err(libc::EINVAL));
    }
}

fn start_supervisor_heartbeat()->Result<(),std::io::Error>{
    // Exact-incarnation slow control. This independent worker does not own
    // service request locks, fd handles or a fast syscall path.
    thread::Builder::new().name("inputd-health".into())
        .spawn(||{
            let mut heartbeat=rustos_svc_runtime::heartbeat::Heartbeat::new(
                rustos_user_abi::syscall::IPC_SERVICE_INPUTD,
            );
            loop {
                let now=rustos_svc_runtime::syscall::monotonic_nanos();
                let _=heartbeat.poll(now);
                // timing(heartbeat): watchdog liveness proof at a fixed cadence independent of input traffic
                thread::sleep(Duration::from_millis(1_000));
            }
        }).map(|_|())
}

fn main() {
    observability_client::info!("inputd", service, "service started");
    service_loop::run();
}

/// Runs at the input-service priority but has no policy authority beyond the
/// existing inputd capability. It sleeps on the MSI-X-associated wait broker,
/// drains at most one ABI-bounded batch, and yields before a recovery backlog
/// can take another batch. This is the QNX-style interrupt-to-service handoff:
/// device progress is independent of any application's read cadence.
fn start_dvm_ingestion_worker(queue: SharedInputQueue, log_state: Arc<DvmIngressLogState>) {
    let result = thread::Builder::new()
        .name(String::from("inputd-dvm-ingress"))
        .spawn(move || {
            // Separates "the worker thread never ran" from "it never reached the
            // wait broker that admits the policy consumer".
            debug_line("inputd: DVM ingress worker running");
            let mut ingest_scratch = vec![InputDvmRecordWire::default(); INPUTD_INGEST_MAX_EVENTS];
            let mut outcomes = Vec::with_capacity(INPUTD_INGEST_MAX_EVENTS);
            let mut pending_events = Vec::with_capacity(INPUTD_INGEST_MAX_EVENTS);
            let mut decoder = dvm_protocol::DvmDecoder::default();
            let mut retry_without_wait = false;
            let mut total_drained = 0_u64;
            let mut next_progress_report = 1_u64;
            let mut nonempty_batches = 0_u64;
            let mut arm_logged = false;
            let profile_turns = option_env!("RUSTOS_INPUTD_INGEST_PROFILE") == Some("1");
            loop {
                if !retry_without_wait {
                    if let Err(errno) = wait_for_dvm_ingress(&mut arm_logged) {
                        debug_line(&format!("inputd: DVM ingestion wait failed errno={errno}"));
                        std::process::exit(134);
                    }
                }
                // The consumer cursor is the only acknowledgement L0 sees and it
                // advances once per broker call, so the credit window is
                // governed by this whole turn rather than by the copy. Split
                // the turn so the dominant phase is a reading, not a guess.
                // Keep exact first-batch liveness lines, but do not insert
                // periodic synchronous debugcon I/O ahead of later input.
                let measure_turn = profile_turns || nonempty_batches == 0;
                let turn_started_ns = measure_turn.then(dvm_session_sync::monotonic_nanos);
                let drained = match drain_transport(&mut ingest_scratch) {
                    Ok(count) => count,
                    Err(errno) => {
                        debug_line(&format!("inputd: DVM ingestion drain failed errno={errno}"));
                        std::process::exit(134);
                    }
                };
                if drained == 0 {
                    retry_without_wait = false;
                    continue;
                }
                let drain_done_ns = measure_turn.then(dvm_session_sync::monotonic_nanos);
                outcomes.clear();
                outcomes.extend(
                    ingest_scratch[..drained]
                        .iter()
                        .map(|record| decoder.consume(record)),
                );
                let decode_done_ns = measure_turn.then(dvm_session_sync::monotonic_nanos);
                total_drained = total_drained.saturating_add(drained as u64);
                nonempty_batches = nonempty_batches.saturating_add(1);
                let report_progress = nonempty_batches == 1
                    || (profile_turns && total_drained >= next_progress_report);
                if report_progress {
                    debug_line(&format!(
                        "inputd: DVM transport progress records={total_drained} batch={drained} batch_seq={nonempty_batches} stage=decoded"
                    ));
                }
                // Start the sync clock after the stage line, not before it.
                // Reporting is record-count bounded, and a debugcon line is
                // a port write per byte; leaving it inside the window made the
                // sampled turn the only expensive one and charged its cost to
                // the phase under investigation. The stage lines still bracket
                // the sync so a hang leaves the same evidence it always did.
                let sync_started_ns = report_progress.then(dvm_session_sync::monotonic_nanos);
                let mut session_sync_deadline = None;
                let mut session_sync_attempts = 0_u32;
                let observations = loop {
                    match dvm_session_sync::apply(
                        &queue,
                        outcomes.as_mut_slice(),
                        &mut pending_events,
                        |now_ns| {
                            *session_sync_deadline.get_or_insert_with(|| {
                                rustos_user_abi::deadline::AbsoluteDeadline::after(
                                    now_ns,
                                    dvm_session_sync::TIMEOUT_NS,
                                )
                            })
                        },
                        notify_netd_dvm_session,
                    ) {
                        Ok(observations) => break observations,
                        Err(errno) => {
                            session_sync_attempts = session_sync_attempts.saturating_add(1);
                            if session_sync_attempts == 1 || session_sync_attempts.is_power_of_two() {
                                debug_line(&format!(
                                    "inputd: DVM session authority sync retry errno={errno} attempt={session_sync_attempts}"
                                ));
                            }
                            let Some(backoff_ns) = session_sync_deadline.and_then(|deadline| {
                                deadline.retry_backoff_ns(
                                    dvm_session_sync::monotonic_nanos(),
                                    dvm_session_sync::retry_backoff_for_attempt(session_sync_attempts),
                                ).ok()
                            }) else {
                                debug_line(&format!(
                                    "inputd: DVM session authority sync timed out errno={errno} attempts={session_sync_attempts}"
                                ));
                                std::process::exit(134);
                            };
                            // SESSION-CUSTODY: keep this decoded, bounded batch
                            // and its decoder epoch private until netd admits
                            // every ordered revoke/grant. Draining later ring
                            // records or resetting the decoder here would lose
                            // the sole authenticated SESSION_START and silently
                            // discard all subsequent input from the live epoch.
                            // timing(backoff): exponential (retry_backoff_for_attempt) and bounded by the
                            // absolute session-sync deadline; netd admission has no completion notification
                            // to this worker, and the batch must stay private until admitted.
                            thread::sleep(Duration::from_nanos(backoff_ns));
                        }
                    }
                };
                if let Some(sync_started_ns) = sync_started_ns {
                    let sync_done_ns = dvm_session_sync::monotonic_nanos();
                    let published = format!(
                        "inputd: DVM transport progress records={total_drained} batch={drained} batch_seq={nonempty_batches} stage=published"
                    );
                    let published_line_bytes = published.len();
                    debug_line(&published);
                    // `sync_done_ns` was taken immediately before that line, so
                    // this brackets exactly one `debug_line`. It is the price of
                    // a debugcon line in this topology, which is what decides
                    // whether any diagnostic belongs on a per-event path - and
                    // it was the whole of the 2 ms this split used to report as
                    // session sync.
                    let log_done_ns = dvm_session_sync::monotonic_nanos();
                    if total_drained >= next_progress_report {
                        next_progress_report = total_drained.saturating_add(256);
                    }
                    // report_progress implies measure_turn for this batch.
                    let turn_started_ns = turn_started_ns.expect("profiled ingress turn start");
                    let drain_done_ns = drain_done_ns.expect("profiled ingress drain end");
                    let decode_done_ns = decode_done_ns.expect("profiled ingress decode end");
                    let drain_ns = drain_done_ns.saturating_sub(turn_started_ns);
                    let decode_ns = decode_done_ns.saturating_sub(drain_done_ns);
                    let sync_ns = sync_done_ns.saturating_sub(sync_started_ns);
                    // The three phases sum to the turn. Wall time from the wake
                    // to here does not, because the stage lines above sit
                    // between them and are not work the other 255 turns do.
                    debug_line(&format!(
                        "inputd: DVM turn split records={total_drained} batch={drained} drain_us={} decode_us={} sync_us={} turn_us={} log_us={} log_bytes={published_line_bytes}",
                        drain_ns / 1_000,
                        decode_ns / 1_000,
                        sync_ns / 1_000,
                        drain_ns.saturating_add(decode_ns).saturating_add(sync_ns) / 1_000,
                        log_done_ns.saturating_sub(sync_done_ns) / 1_000,
                    ));
                }
                log_dvm_ingress_observation_flags(&log_state, observations);
                retry_without_wait = ingest_batch_needs_immediate_retry(drained);
                if retry_without_wait {
                    // A hostile or recovering producer cannot retain the
                    // interactive class across unbounded batches. Continue
                    // after the yield without waiting for another MSI-X edge:
                    // a full batch is proof that backlog may remain. L0 rings
                    // every committed record to close the stale-cursor wake
                    // race, but this worker does not depend on a later record
                    // arriving to finish an already-admitted batch.
                    // timing(pace): a bounded one-batch yield, not a wait on a condition.
                    thread::yield_now();
                }
            }
        });
    if let Err(error) = result {
        // The generic Rust thread panic only says EINVAL/ENOMEM; record the
        // syscall errno on debugcon so a failed clone is distinguishable
        // from a policy-consumer wait that never makes progress.
        debug_line(&format!(
            "inputd: DVM ingestion worker spawn failed errno={}",
            error.raw_os_error().unwrap_or(libc::EAGAIN),
        ));
        std::process::exit(134);
    }
}

fn ingest_batch_needs_immediate_retry(drained: usize) -> bool {
    drained == INPUTD_INGEST_MAX_EVENTS
}

/// Startup expiry for DVM aperture admission, measured from the first wait
/// call. The kernel parks the worker on its admission-readiness epoch (woken by
/// aperture install, revoke quiescence, withdraw and driver-domain doorbells),
/// so this is a deadline handed to the broker, not a retry interval.
// timing(expiry): startup expiry of the DVM aperture admission wait; the
// broker parks on its admission epoch and no retry or backoff timer exists.
const DVM_ADMISSION_TIMEOUT_NS: u64 = 30_000_000_000;

/// How the wait broker's refusal is handled. A signal-style interruption keeps
/// waiting for the remaining budget; the broker's `ETIMEDOUT` expiry and every
/// other errno (sticky `ENODEV` refusal, `EPERM`, ...) end the worker so the
/// supervisor sees the failure.
#[derive(Debug, PartialEq, Eq)]
enum DvmWaitOutcome {
    Continue,
    Expired,
    Refused,
}

fn dvm_wait_outcome(errno: i32) -> DvmWaitOutcome {
    match errno {
        libc::EINTR => DvmWaitOutcome::Continue,
        libc::ETIMEDOUT => DvmWaitOutcome::Expired,
        _ => DvmWaitOutcome::Refused,
    }
}

/// Remaining admission budget; zero means the startup deadline has passed.
fn dvm_admission_remaining_ns(started_ns: u64, now_ns: u64) -> u64 {
    DVM_ADMISSION_TIMEOUT_NS.saturating_sub(now_ns.saturating_sub(started_ns))
}

/// The inputd half of the input-ring arm handshake. RustOS sets
/// `POLICY_CONSUMER_READY` inside the first successful wait-broker call, so
/// this worker *is* the arm request; the L0 relay polls the flag (see
/// `InputArmWatch` in `rustos-driver-domain-host`). The outcome is logged once,
/// so a boot that never arms names the half that was missing instead of ending
/// in a silent deadline on either side.
fn wait_for_dvm_ingress(armed_logged: &mut bool) -> Result<(), i32> {
    let started_ns = dvm_session_sync::monotonic_nanos();
    loop {
        let now_ns = dvm_session_sync::monotonic_nanos();
        let remaining_ns = dvm_admission_remaining_ns(started_ns, now_ns);
        if remaining_ns == 0 {
            debug_line(&format!(
                "inputd: DVM ingress arm state=failed errno={} waited_ms={}",
                libc::ETIMEDOUT,
                now_ns.saturating_sub(started_ns) / 1_000_000
            ));
            return Err(libc::ETIMEDOUT);
        }
        let result = syscall1(SYS_RUSTOS_INPUT_WAIT_BROKER, remaining_ns);
        if result >= 0 {
            if !*armed_logged {
                *armed_logged = true;
                let waited_ms = dvm_session_sync::monotonic_nanos().saturating_sub(started_ns)
                    / 1_000_000;
                debug_line(&format!(
                    "inputd: DVM ingress arm state=armed waited_ms={waited_ms}"
                ));
            }
            return Ok(());
        }
        let errno = last_errno();
        match dvm_wait_outcome(errno) {
            // A signal-style interruption is not loss of the ingress authority;
            // exiting here would drop the keyboard for the whole system.
            DvmWaitOutcome::Continue => {}
            DvmWaitOutcome::Expired => {
                debug_line(&format!(
                    "inputd: DVM ingress arm state=failed errno={errno} waited_ms={}",
                    dvm_session_sync::monotonic_nanos().saturating_sub(started_ns) / 1_000_000
                ));
                return Err(errno);
            }
            DvmWaitOutcome::Refused => {
                debug_line(&format!(
                    "inputd: DVM ingress arm state=failed errno={errno} permanent=true"
                ));
                return Err(errno);
            }
        }
    }
}

fn log_dvm_ingress_observations(queue: &SharedInputQueue, state: &DvmIngressLogState) {
    if state.keyboard.load(Ordering::Relaxed) && state.pointer.load(Ordering::Relaxed) {
        return;
    }
    let observations = lock_input_queue(queue).take_dvm_ingress_observations();
    log_dvm_ingress_observation_flags(state, observations);
}

fn log_dvm_ingress_observation_flags(
    state: &DvmIngressLogState,
    (dvm_keyboard, dvm_pointer): (bool, bool),
) {
    let (log_keyboard, log_pointer) = state.claim(dvm_keyboard, dvm_pointer);
    if log_keyboard {
        debug_line("inputd: DVM keyboard ingress observed");
    }
    if log_pointer {
        debug_line("inputd: DVM pointer ingress observed");
    }
}

fn dispatch(
    request: &InputdIpcRequest,
    response: &mut InputdIpcResponse,
    queue: &mut InputQueue,
) -> i32 {
    match request.op {
        INPUTD_IPC_OP_PING => {
            response.approved_len = request.requested_len;
            0
        }
        INPUTD_IPC_OP_STATS => match fetch_stats(queue) {
            Ok(stats) => {
                response.stats = stats;
                0
            }
            Err(errno) => errno,
        },
        _ => libc::EINVAL,
    }
}

fn dispatch_read(
    request: &InputdIpcRequest,
    queue: &mut InputQueue,
    payload: &mut [u8; INPUTD_READ_PAYLOAD_CAPACITY],
    copyout: impl FnOnce(&InputdIpcRequest, &[u8]) -> Result<(), i32>,
) -> Result<usize, i32> {
    // The service loop verified the stamped subject; the broker revalidates
    // the kernel permit and exact description at copyout. Queue custody does
    // not move until that one bounded, non-IPC copy returns successfully.
    let limit = match request.access {
        INPUTD_ACCESS_NATIVE => INPUTD_MAX_NATIVE_READ_BYTES,
        INPUTD_ACCESS_EVDEV => INPUTD_MAX_EVDEV_READ_BYTES,
        _ => return Err(libc::EINVAL),
    };
    let requested = request.requested_len.min(limit) as usize;
    let staged = match request.access {
        INPUTD_ACCESS_NATIVE => stage_native_payload(queue, payload, requested)?,
        INPUTD_ACCESS_EVDEV => stage_evdev_payload(queue, payload, requested)?,
        _ => return Err(libc::EINVAL),
    };
    copyout(request, &payload[..staged.bytes])?;
    let written = staged.bytes;
    staged.consume(queue);
    Ok(written)
}

fn drain_transport(records: &mut [InputDvmRecordWire]) -> Result<usize, i32> {
    if records.len() != INPUTD_INGEST_MAX_EVENTS {
        debug_line(&format!(
            "inputd: invalid ingest scratch length={} expected={}",
            records.len(),
            INPUTD_INGEST_MAX_EVENTS
        ));
        return Err(libc::EINVAL);
    }
    let mut count = 0_u32;
    let args = InputIngestBrokerArgs {
        abi_version: INPUTD_IPC_ABI_VERSION,
        reserved0: 0,
        reserved1: 0,
        out_records_ptr: records.as_mut_ptr() as u64,
        out_capacity: records.len() as u32,
        reserved2: 0,
        out_count_ptr: (&mut count as *mut u32) as u64,
    };
    let result = syscall1(
        SYS_RUSTOS_INPUT_INGEST_BROKER,
        (&args as *const InputIngestBrokerArgs) as u64,
    );
    if result < 0 {
        let errno = last_errno();
        debug_line(&format!(
            "inputd: ingest broker syscall rejected raw={result} errno={errno}"
        ));
        return Err(errno);
    }
    Ok((count as usize).min(records.len()))
}

fn netd_dvm_session_request_with_deadline(
    epoch: u32,
    action: u64,
    pid: u64,
    tid: u64,
    deadline: rustos_user_abi::deadline::AbsoluteDeadline,
    now_ns: u64,
) -> Result<(NetdIpcRequest, u64), i32> {
    // Preserve the immutable transaction end on the wire. The bounded IPC
    // syscall receives only this attempt's remaining interactive-control
    // budget; kernel and netd enforce the effective end as
    // `min(transaction_end, admission_time + class_cap)`.
    let timeout_ms = deadline
        .child_timeout_ms(now_ns, dvm_session_sync::CALL_DEADLINE_MS)
        .map_err(|_| libc::ETIMEDOUT)?;
    Ok((
        NetdIpcRequest {
            version: NETD_IPC_ABI_VERSION,
            op: NETD_IPC_OP_DVM_SESSION,
            pid,
            tid,
            arg0: u64::from(epoch),
            arg1: action,
            // Admission may tighten deadline_ns on each attempt; the immutable
            // transaction tag lets netd ACK an exact revoke whose reply was lost.
            operation_lo: deadline.end_ns(),
            deadline_ns: deadline.end_ns(),
            ..NetdIpcRequest::default()
        },
        timeout_ms,
    ))
}

fn notify_netd_dvm_session(
    epoch: u32,
    action: u64,
    deadline: rustos_user_abi::deadline::AbsoluteDeadline,
) -> Result<(), i32> {
    if epoch == 0 || !matches!(action, NETD_DVM_SESSION_GRANT | NETD_DVM_SESSION_REVOKE) {
        return Err(libc::EINVAL);
    }
    let endpoint = rustos_svc_runtime::ipc::lookup_service_endpoint(IPC_SERVICE_NETD);
    if endpoint < 0 {
        let errno = (-endpoint).try_into().unwrap_or(libc::EIO);
        debug_line(&format!(
            "inputd: netd DVM session lookup failed errno={errno}"
        ));
        return Err(errno);
    }
    let pid = syscall0(rustos_user_abi::linux::SYS_GETPID);
    let tid = syscall0(rustos_user_abi::linux::SYS_GETTID);
    if pid <= 0 || tid <= 0 {
        debug_line(&format!(
            "inputd: netd DVM session identity failed pid={pid} tid={tid}"
        ));
        return Err(libc::ESRCH);
    }
    let (request, timeout_ms) = netd_dvm_session_request_with_deadline(
        epoch,
        action,
        pid as u64,
        tid as u64,
        deadline,
        dvm_session_sync::monotonic_nanos(),
    )?;
    let mut response = NetdIpcResponse::default();
    // SAFETY: `request` is readable for NETD_IPC_REQUEST_HEADER_SIZE bytes (the
    // header is a prefix of `NetdIpcRequest`, whose size is header + payload) and
    // `response` is writable for its full size; both outlive the call, which is
    // finitely bounded by `timeout_ms` and keeps no pointer after it returns.
    let received = unsafe {
        rustos_svc_runtime::ipc::call_bounded(
            endpoint as u64,
            (&request as *const NetdIpcRequest).cast(),
            NETD_IPC_REQUEST_HEADER_SIZE,
            (&mut response as *mut NetdIpcResponse).cast(),
            size_of::<NetdIpcResponse>(),
            timeout_ms,
        )
    };
    if received < 0 {
        let errno = (-received).try_into().unwrap_or(libc::EIO);
        debug_line(&format!(
            "inputd: netd DVM session call failed errno={errno}"
        ));
        return Err(errno);
    }
    if received as usize != rustos_user_abi::syscall::NETD_IPC_RESPONSE_HEADER_SIZE
        || response.version != NETD_IPC_ABI_VERSION
        || response.op != NETD_IPC_OP_DVM_SESSION
    {
        debug_line(&format!(
            "inputd: netd DVM session response malformed received={received} version={} op={}",
            response.version, response.op
        ));
        return Err(libc::EPROTO);
    }
    if response.status != 0 {
        debug_line(&format!(
            "inputd: netd DVM session rejected status={} epoch={epoch} action={action}",
            response.status
        ));
        return Err(response.status);
    }
    Ok(())
}

fn apply_dvm_ingress_wire(queue: &mut InputQueue, wire: &InputIngressWire) {
    match wire.kind {
        INPUTD_INGRESS_KIND_DVM_LINUX_KEY
            if wire.access == INPUTD_ACCESS_NATIVE
                && (wire.flags == INPUTD_INGRESS_FLAG_DVM_SOURCE
                    || wire.flags
                        == (INPUTD_INGRESS_FLAG_DVM_SOURCE | INPUTD_INGRESS_FLAG_RESET_STATE)) =>
        {
            if wire.flags & INPUTD_INGRESS_FLAG_RESET_STATE != 0 {
                queue.reset_dvm_input();
                return;
            }
            queue.push_dvm_linux_key(wire.keyboard.code, wire.keyboard.action);
        }
        INPUTD_INGRESS_KIND_POINTER_PACKET
            if wire.access == INPUTD_ACCESS_NATIVE
                && wire.flags == INPUTD_INGRESS_FLAG_DVM_SOURCE =>
        {
            queue.push_dvm_pointer_packet(wire.pointer_packet);
        }
        INPUTD_INGRESS_KIND_POINTER_POSITION
            if wire.access == INPUTD_ACCESS_NATIVE
                && wire.flags == INPUTD_INGRESS_FLAG_DVM_SOURCE =>
        {
            queue.push_dvm_pointer_position(wire.pointer_position);
        }
        _ => {}
    }
}

#[derive(Default)]
struct StagedInputRead {
    bytes: usize,
    native: usize,
    old_tail: usize,
    new_tail: [input_evdev::LinuxInputEvent; input_evdev::MAX_EVDEV_EVENTS_PER_INPUT_EVENT],
    new_tail_len: usize,
}

impl StagedInputRead {
    fn consume(self, queue: &mut InputQueue) {
        queue.consume_prefix(self.native);
        drop(queue.evdev_tail.drain(..self.old_tail));
        queue.evdev_tail.extend(&self.new_tail[..self.new_tail_len]);
    }
}

fn stage_native_payload(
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

fn stage_evdev_payload(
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
fn fill_native_payload(queue: &mut InputQueue, payload: &mut [u8; INPUTD_READ_PAYLOAD_CAPACITY], len: usize) -> Result<usize, i32> {
    let staged = stage_native_payload(queue, payload, len)?;
    let written = staged.bytes;
    staged.consume(queue);
    Ok(written)
}

#[cfg(test)]
fn fill_evdev_payload(queue: &mut InputQueue, payload: &mut [u8; INPUTD_READ_PAYLOAD_CAPACITY], len: usize) -> Result<usize, i32> {
    let staged = stage_evdev_payload(queue, payload, len)?;
    let written = staged.bytes;
    staged.consume(queue);
    Ok(written)
}

fn commit_read_copyout(request: &InputdIpcRequest, source: &[u8]) -> Result<(), i32> {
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

fn fetch_stats(queue: &InputQueue) -> Result<InputStatsWire, i32> {
    let mut stats = fetch_broker_stats()?;
    merge_queue_stats(&mut stats, queue);
    Ok(stats)
}

fn fetch_broker_stats() -> Result<InputStatsWire, i32> {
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

fn merge_queue_stats(stats: &mut InputStatsWire, queue: &InputQueue) {
    stats.queued = stats.queued.saturating_add(queue.len() as u64);
    stats.dropped_discrete = stats
        .dropped_discrete
        .saturating_add(queue.dropped_discrete);
    stats.dropped_lossy = stats.dropped_lossy.saturating_add(queue.dropped_lossy);
    stats.readiness_generation = queue.readiness_generation;
}

fn publish_readiness(generation: u64, before: [bool; 2], after: [bool; 2]) {
    #[cfg(test)]
    let _ = (generation, before, after);
    #[cfg(not(test))]
    {
        for (index, object_id) in [WAITSET_INPUT_NATIVE_OBJECT_ID, WAITSET_INPUT_EVDEV_OBJECT_ID]
            .into_iter().enumerate()
        {
            if before[index] == after[index] { continue; }
            let flags = if after[index] { WAITSET_SIGNAL_FLAG_READY } else { 0 };
            let args = WaitSetSignalBrokerArgs {
                abi_version: WAITSET_ABI_VERSION,
                provider: WAITSET_PROVIDER_INPUTD,
                flags,
                object_id,
                generation,
                reserved0: 0,
            };
            let result = syscall1(
                SYS_RUSTOS_WAITSET_SIGNAL_BROKER,
                (&args as *const WaitSetSignalBrokerArgs) as u64,
            );
            if result < 0 {
                debug_line("inputd: readiness publication failed");
                std::process::exit(134);
            }
        }
    }
}

fn dispatch_commercial_request(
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

fn validate_commercial_request(request: &CommercialMaxProtocolRequest) -> Result<(), i32> {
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

fn write_stats_payload(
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

fn validate(received: usize, request: &InputdIpcRequest) -> Result<(), i32> {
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

fn input_descriptor(label: &str, op: u16) -> CommercialMaxProtocolDescriptorWire {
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

fn input_capability(label: &str, op: u16) -> CommercialMaxCapabilityLeaseWire {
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

fn copy_label(src: &[u8], dest: &mut [u8], len: &mut u16) {
    let count = src.len().min(dest.len());
    dest[..count].copy_from_slice(&src[..count]);
    *len = count as u16;
}

fn write_payload_struct<T>(value: &T, dest: &mut [u8]) -> u32 {
    // SAFETY: `value` is a live `&T` and the view is exactly `size_of::<T>()` bytes,
    // read-only and copied immediately. Callers pass `repr(C)` integer wire structs
    // without padding (InputStatsWire: eight u64, two u32, one u64).
    let bytes = unsafe { slice::from_raw_parts((value as *const T).cast::<u8>(), size_of::<T>()) };
    let count = bytes.len().min(dest.len());
    dest[..count].copy_from_slice(&bytes[..count]);
    count as u32
}

fn read_unaligned<T: Copy>(buffer: &[u8]) -> T {
    assert!(buffer.len() >= size_of::<T>());
    // SAFETY: the assert guarantees `size_of::<T>()` readable bytes; `read_unaligned`
    // needs no alignment, and `T: Copy` wire types are plain integers for which
    // every bit pattern is valid.
    unsafe { core::ptr::read_unaligned(buffer.as_ptr().cast::<T>()) }
}

fn syscall0(number: u64) -> i64 {
    // SAFETY: raw `syscall(2)` with no pointer arguments; the number is one of the
    // RustOS broker numbers, which validate everything themselves.
    unsafe { libc::syscall(number as libc::c_long) as i64 }
}

fn syscall1(number: u64, arg0: u64) -> i64 {
    // SAFETY: raw `syscall(2)` whose one argument is either an integer or the address
    // of a broker args struct the caller keeps alive across the call; the kernel
    // copies it by value and validates every embedded pointer.
    unsafe { libc::syscall(number as libc::c_long, arg0) as i64 }
}

fn last_errno() -> i32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

fn debug_line(message: &str) {
    let bytes = message.as_bytes();
    let len = bytes.len().min(1023);
    let mut line = [0_u8; 1024];
    line[..len].copy_from_slice(&bytes[..len]);
    line[len] = b'\n';
    rustos_svc_runtime::ipc::debug_bytes(&line[..len + 1]);
}

// Native ABI revision stamp (hint, not authority); see docs/architecture/evolution-rules.md.
rustos_user_abi::native_abi_note!();

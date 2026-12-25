//! Input policy queue, coalescing rules, overflow shedding, and readiness guard.
//!
//! - **Owner:** `inputd` owns the translated event queue and readiness generation.
//! - **Boundary:** Translated DVM events and queue capacity limits enter here.
//! - **Lifecycle:** Events are pushed under `InputQueueGuard`, staged by read
//!   handlers, and readiness edges are published after releasing the queue lock.
//! - **Concurrency:** `InputQueueGuard` drops the mutex guard before publishing
//!   wait-set readiness; generation overflow fails closed.
//! - **Failure:** Queue pressure sheds lossy classes first and preserves discrete
//!   releases; synchronization or generation exhaustion exits explicitly (134).
//! - **Forbidden:** No polling, no lossy key/button release coalescing, and no
//!   readiness publication while holding the queue lock.
//! - **Evidence:** `input-delivery-lifecycle`, `dvm-input-ingress`, and `waitset`.

use std::mem::ManuallyDrop;

use super::*;

pub(super) struct InputQueue {
    pub(super) events: VecDeque<input_evdev::InputEvent>,
    // Remaining evdev records from one native event on a short read.
    pub(super) evdev_tail: VecDeque<input_evdev::LinuxInputEvent>,
    pub(super) dvm_keyboard: KeyboardDriver,
    pub(super) dvm_keyboard_observed: bool,
    pub(super) dvm_pointer_observed: bool,
    pub(super) dropped_discrete: u64,
    pub(super) dropped_lossy: u64,
    pub(super) dvm_pointer_buttons: u8,
    pub(super) published_pointer_buttons: u8,
    pub(super) readiness_generation: u64,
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

pub(super) type SharedInputQueueState = queue_handoff::QueueHandoff<InputQueue>;

pub(super) type SharedInputQueue = Arc<SharedInputQueueState>;

pub(super) struct InputQueueGuard<'a> {
    inner: ManuallyDrop<MutexGuard<'a, InputQueue>>,
    before: [bool; 2],
}

impl<'a> InputQueueGuard<'a> {
    pub(super) fn new(inner: MutexGuard<'a, InputQueue>) -> Self {
        let before = inner.levels();
        Self {
            inner: ManuallyDrop::new(inner),
            before,
        }
    }
}

impl std::ops::Deref for InputQueueGuard<'_> {
    type Target = InputQueue;

    fn deref(&self) -> &InputQueue {
        &self.inner
    }
}

impl std::ops::DerefMut for InputQueueGuard<'_> {
    fn deref_mut(&mut self) -> &mut InputQueue {
        &mut self.inner
    }
}

impl Drop for InputQueueGuard<'_> {
    fn drop(&mut self) {
        // SAFETY: `Drop::drop` runs at most once, so `self.inner` is moved out
        // exactly once and never accessed again afterwards.
        let mut queue = unsafe { ManuallyDrop::take(&mut self.inner) };
        let after = queue.levels();
        if self.before == after {
            return;
        }
        let Some(generation) = queue.readiness_generation.checked_add(1) else {
            drop(queue);
            debug_line("inputd: readiness generation exhausted");
            std::process::exit(134);
        };
        queue.readiness_generation = generation;
        // Wait-set wake fan-out must not hold the policy queue lock. The
        // broker refuses out-of-order local generations for each access ABI.
        drop(queue);
        publish_readiness(generation, self.before, after);
    }
}

pub(super) fn lock_input_queue(queue: &SharedInputQueue) -> InputQueueGuard<'_> {
    InputQueueGuard::new(queue.reader().unwrap_or_else(|| {
        debug_line("inputd: input queue reader synchronization failed");
        std::process::exit(134);
    }))
}

pub(super) fn lock_input_queue_for_ingestion(queue: &SharedInputQueue) -> InputQueueGuard<'_> {
    InputQueueGuard::new(queue.ingress().unwrap_or_else(|| {
        debug_line("inputd: input queue ingress synchronization failed");
        std::process::exit(134);
    }))
}

impl InputQueue {
    pub(super) fn len(&self) -> usize {
        self.events.len()
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub(super) fn push(&mut self, event: input_evdev::InputEvent) {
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
    pub(super) fn make_room_for(&mut self, event: input_evdev::InputEvent) -> bool {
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

    pub(super) fn count_dropped(&mut self, class: OverflowClass) {
        match class {
            OverflowClass::Press | OverflowClass::Release => {
                self.dropped_discrete = self.dropped_discrete.saturating_add(1);
            }
            _ => self.dropped_lossy = self.dropped_lossy.saturating_add(1),
        }
    }

    /// Index of the oldest release that a later release of the same
    /// (kind, code) supersedes. Only called when the queue is full of releases.
    pub(super) fn oldest_duplicate_release(&self, incoming: input_evdev::InputEvent) -> Option<usize> {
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
    pub(super) fn pop_front(&mut self) -> Option<input_evdev::InputEvent> {
        self.events.pop_front()
    }

    pub(super) fn consume_prefix(&mut self, count: usize) {
        if count == 0 {
            return;
        }
        drop(self.events.drain(..count));
    }

    pub(super) fn levels(&self) -> [bool; 2] {
        let native = !self.events.is_empty();
        [native, native || !self.evdev_tail.is_empty()]
    }

    /// Translate a Linux `EV_KEY` value from the DVM only in ring 3.  This
    /// keeps layout, modifiers, lock state, and printable text in ring 3
    /// instead of leaking Linux codes into apps.
    pub(super) fn push_dvm_linux_key(&mut self, linux_code: u32, action: u16) {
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

    pub(super) fn reset_dvm_input(&mut self) {
        self.dvm_keyboard.reset_provider_state();
        while let Some(event) = self.dvm_keyboard.pop_event() {
            self.push_keyboard_driver_event(event);
        }
        self.dvm_pointer_buttons = 0;
        self.publish_pointer_button_edges();
    }

    pub(super) fn push_pointer_motion_and_scroll(&mut self, packet: InputPointerPacketWire) {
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

    pub(super) fn push_dvm_pointer_packet(&mut self, packet: InputPointerPacketWire) {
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

    pub(super) fn push_dvm_pointer_position(&mut self, position: InputPointerPositionWire) {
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
    pub(super) fn take_dvm_ingress_observations(&mut self) -> (bool, bool) {
        let keyboard = std::mem::take(&mut self.dvm_keyboard_observed);
        let pointer = std::mem::take(&mut self.dvm_pointer_observed);
        (keyboard, pointer)
    }

    pub(super) fn push_keyboard_driver_event(&mut self, event: KeyboardEvent) {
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

    pub(super) fn publish_pointer_button_edges(&mut self) {
        let current = self.dvm_pointer_buttons;
        let previous = self.published_pointer_buttons;
        self.published_pointer_buttons = current;
        self.push_pointer_button_edge(previous, current, input_evdev::POINTER_BUTTON_LEFT as u8);
        self.push_pointer_button_edge(previous, current, input_evdev::POINTER_BUTTON_RIGHT as u8);
        self.push_pointer_button_edge(previous, current, input_evdev::POINTER_BUTTON_MIDDLE as u8);
        self.push_pointer_button_edge(previous, current, input_evdev::POINTER_BUTTON_X1 as u8);
        self.push_pointer_button_edge(previous, current, input_evdev::POINTER_BUTTON_X2 as u8);
    }

    pub(super) fn push_pointer_button_edge(&mut self, previous: u8, current: u8, button_mask: u8) {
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

pub(super) fn can_coalesce(existing: input_evdev::InputEvent, next: input_evdev::InputEvent) -> bool {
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

pub(super) fn same_motion_direction(left: i32, right: i32) -> bool {
    left == 0 || right == 0 || (left > 0) == (right > 0)
}

/// How expendable an event is when the queue overflows; lower is shed first.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum OverflowClass {
    Position = 0,
    Repeat = 1,
    Scroll = 2,
    Press = 3,
    Release = 4,
}

impl OverflowClass {
    pub(super) const EVICTION_ORDER: [OverflowClass; 4] = [
        OverflowClass::Position,
        OverflowClass::Repeat,
        OverflowClass::Scroll,
        OverflowClass::Press,
    ];
}

pub(super) fn overflow_class(event: input_evdev::InputEvent) -> OverflowClass {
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

pub(super) fn merge_coalesced_event(existing: &mut input_evdev::InputEvent, next: input_evdev::InputEvent) {
    if existing.kind != input_evdev::INPUT_KIND_POINTER_POSITION {
        existing.value0 = existing.value0.saturating_add(next.value0);
        existing.value1 = existing.value1.saturating_add(next.value1);
    }
}

pub(super) fn keyboard_action_to_inputd(action: KeyAction) -> u16 {
    match action {
        KeyAction::Pressed => input_evdev::INPUT_ACTION_PRESSED,
        KeyAction::Released => input_evdev::INPUT_ACTION_RELEASED,
        KeyAction::Repeated => input_evdev::INPUT_ACTION_REPEATED,
    }
}

impl InputQueue {
    pub(super) fn apply_dvm_event(&mut self, event: dvm_protocol::DvmEvent) {
        use dvm_protocol::DvmEvent;
        match event {
            DvmEvent::Key { code, action } => self.push_dvm_linux_key(code, action),
            DvmEvent::PointerPacket(packet) => self.push_dvm_pointer_packet(packet),
            DvmEvent::PointerPosition(position) => self.push_dvm_pointer_position(position),
        }
    }
}


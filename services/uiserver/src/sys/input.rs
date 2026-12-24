//! Linux evdev and RustOS input reads and event translation.

use super::*;

/// Read only the descriptor selected by the worker's level-triggered epoll.
/// Another consumer or a stale edge yields an empty nonblocking batch.
pub(crate) fn read_ready_input(fd: &OwnedFd, events: &mut [InputEvent]) -> Result<usize, i32> {
    if events.is_empty() {
        return Ok(0);
    }
    let fd = fd.as_raw_fd();
    if running_on_rustos() {
        let bytes = match read(
            fd,
            events.as_mut_ptr().cast::<c_void>(),
            std::mem::size_of_val(events),
        ) {
            Ok(bytes) => bytes,
            Err(EAGAIN) => return Ok(0),
            Err(err) => return Err(err),
        };
        if bytes == 0 {
            return Ok(0);
        }
        if bytes % size_of::<InputEvent>() != 0 {
            return Err(5);
        }
        return Ok(bytes / size_of::<InputEvent>());
    }

    read_linux_evdev(fd, events, &mut input_translation_state().lock().unwrap_or_else(|p| p.into_inner()))
}

fn read_linux_evdev(fd: i32, events: &mut [InputEvent], state: &mut InputTranslationState) -> Result<usize, i32> {
    let mut raw_events = [LinuxInputEvent::default(); MAX_EVDEV_EVENTS_PER_READ];
    // Translation emits no more than one event per record. Never consume
    // records that do not fit the output: a dropped tail can include releases.
    let count = events.len().min(raw_events.len());
    let bytes = match read(
        fd, raw_events.as_mut_ptr().cast::<c_void>(), std::mem::size_of_val(&raw_events[..count]),
    ) {
        Ok(bytes) => bytes,
        Err(EAGAIN) => return Ok(0),
        Err(err) => return Err(err),
    };
    if bytes % size_of::<LinuxInputEvent>() != 0 {
        return Err(libc::EIO);
    }
    let mut written = 0;
    for &raw in &raw_events[..bytes / size_of::<LinuxInputEvent>()] {
        if let Some(event) = translate_linux_input_event(state, raw) {
            events[written] = event;
            written += 1;
        }
    }
    Ok(written)
}

#[cfg(test)]
#[test]
fn evdev_batch_boundary_preserves_following_release_record() {
    use std::io::Write;
    let (reader, mut writer) = std::os::unix::net::UnixStream::pair().unwrap();
    for value in [1_i32, 0] {
        let mut bytes = [0_u8; size_of::<LinuxInputEvent>()];
        bytes[16..18].copy_from_slice(&EV_KEY.to_ne_bytes());
        bytes[18..20].copy_from_slice(&BTN_LEFT.to_ne_bytes());
        bytes[20..24].copy_from_slice(&value.to_ne_bytes());
        writer.write_all(&bytes).unwrap();
    }
    // Keep both records in the socket across the first one-record read.
    drop(writer);
    let mut state = InputTranslationState::default();
    let mut event = [InputEvent::default()];
    assert_eq!(read_linux_evdev(reader.as_raw_fd(), &mut event, &mut state), Ok(1));
    assert_eq!(event[0].action, INPUT_ACTION_PRESSED);
    assert_eq!(read_linux_evdev(reader.as_raw_fd(), &mut event, &mut state), Ok(1));
    assert_eq!(event[0].action, INPUT_ACTION_RELEASED);
}

pub(super) fn translate_linux_input_event(
    state: &mut InputTranslationState,
    raw: LinuxInputEvent,
) -> Option<InputEvent> {
    match raw.kind {
        EV_KEY => {
            if raw.code >= BTN_LEFT {
                let code = linux_pointer_button_to_rustos(raw.code)?;
                return Some(InputEvent {
                    kind: INPUT_KIND_POINTER_BUTTON,
                    action: linux_key_value_to_action(raw.value)?,
                    code,
                    value0: 0,
                    value1: 0,
                    modifiers: 0,
                    text: 0,
                });
            }

            let key_code = input_evdev::linux_key_code_to_rustos(u32::from(raw.code))?;
            state
                .keyboard
                .inject_key_transition(key_code, linux_key_value_is_release(raw.value)?);
            let keyboard_event = state.keyboard.pop_event()?;
            Some(InputEvent {
                kind: INPUT_KIND_KEYBOARD,
                action: keyboard_action_to_input(keyboard_event.action),
                code: keyboard_event.code as u32,
                value0: 0,
                value1: 0,
                modifiers: keyboard_event.modifiers.bits() as u32,
                text: keyboard_event.text.unwrap_or(0) as u32,
            })
        }
        EV_REL => match raw.code {
            REL_X => Some(InputEvent {
                kind: INPUT_KIND_POINTER_MOTION,
                action: INPUT_ACTION_NONE,
                code: 0,
                value0: raw.value,
                value1: 0,
                modifiers: 0,
                text: 0,
            }),
            REL_Y => Some(InputEvent {
                kind: INPUT_KIND_POINTER_MOTION,
                action: INPUT_ACTION_NONE,
                code: 0,
                value0: 0,
                value1: raw.value,
                modifiers: 0,
                text: 0,
            }),
            REL_WHEEL => Some(InputEvent {
                kind: INPUT_KIND_POINTER_SCROLL,
                action: INPUT_ACTION_NONE,
                code: 0,
                value0: raw.value,
                value1: 0,
                modifiers: 0,
                text: 0,
            }),
            REL_HWHEEL => Some(InputEvent {
                kind: INPUT_KIND_POINTER_SCROLL,
                action: INPUT_ACTION_NONE,
                code: 0,
                value0: 0,
                value1: raw.value,
                modifiers: 0,
                text: 0,
            }),
            _ => None,
        },
        EV_ABS => match raw.code {
            ABS_X => {
                state.abs_x = raw.value;
                Some(InputEvent {
                    kind: INPUT_KIND_POINTER_POSITION,
                    action: INPUT_ACTION_NONE,
                    code: 0,
                    value0: state.abs_x,
                    value1: state.abs_y,
                    modifiers: 0,
                    text: 0,
                })
            }
            ABS_Y => {
                state.abs_y = raw.value;
                Some(InputEvent {
                    kind: INPUT_KIND_POINTER_POSITION,
                    action: INPUT_ACTION_NONE,
                    code: 0,
                    value0: state.abs_x,
                    value1: state.abs_y,
                    modifiers: 0,
                    text: 0,
                })
            }
            _ => None,
        },
        EV_SYN if raw.code == SYN_REPORT => None,
        _ => None,
    }
}

pub(super) fn linux_key_value_to_action(value: i32) -> Option<u16> {
    match value {
        0 => Some(INPUT_ACTION_RELEASED),
        1 => Some(INPUT_ACTION_PRESSED),
        2 => Some(INPUT_ACTION_REPEATED),
        _ => None,
    }
}

pub(super) fn linux_key_value_is_release(value: i32) -> Option<bool> {
    match value {
        0 => Some(true),
        1 | 2 => Some(false),
        _ => None,
    }
}

pub(super) fn keyboard_action_to_input(action: KeyAction) -> u16 {
    match action {
        KeyAction::Pressed => INPUT_ACTION_PRESSED,
        KeyAction::Released => INPUT_ACTION_RELEASED,
        KeyAction::Repeated => INPUT_ACTION_REPEATED,
    }
}

pub(super) fn linux_pointer_button_to_rustos(code: u16) -> Option<u32> {
    Some(match code {
        BTN_LEFT => POINTER_BUTTON_LEFT,
        BTN_RIGHT => POINTER_BUTTON_RIGHT,
        BTN_MIDDLE => POINTER_BUTTON_MIDDLE,
        BTN_SIDE => POINTER_BUTTON_X1,
        BTN_EXTRA => POINTER_BUTTON_X2,
        _ => return None,
    })
}

/// Use the same evdev table as inputd for events sent back out to Wayland.
pub(crate) fn rustos_key_code_to_linux(code: u32) -> Option<u32> {
    input_evdev::rustos_key_code_to_linux(code).map(u32::from)
}

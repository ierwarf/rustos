use rustos_user_abi::syscall::{
    InputDvmRecordWire, InputPointerPacketWire, InputPointerPositionWire, INPUTD_DVM_RECORD_BYTES,
    INPUTD_DVM_RECORD_FLAG_RESET,
};
use rustos_user_abi::ui::{INPUT_ACTION_PRESSED, INPUT_ACTION_RELEASED, INPUT_ACTION_REPEATED};

const MAGIC: [u8; 4] = *b"RDI1";
const VERSION: u8 = 3;
const KIND_SESSION_START: u8 = 0;
const KIND_KEY: u8 = 1;
const KIND_POINTER: u8 = 2;
const KIND_SESSION_END: u8 = 3;
const KIND_POINTER_POSITION: u8 = 4;
const LINUX_EVDEV_KEY_MAX: u16 = 0x02ff;
const POINTER_BUTTON_MASK: u8 = 0x1f;
const POINTER_POSITION_MAX_X: u16 = 7679;
const POINTER_POSITION_MAX_Y: u16 = 4319;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum DvmOutcome {
    #[default]
    Ignore,
    Event(DvmEvent),
    Barrier(DvmSessionBarrier),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DvmEvent {
    Key { code: u32, action: u16 },
    PointerPacket(InputPointerPacketWire),
    PointerPosition(InputPointerPositionWire),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct DvmSessionBarrier {
    pub(super) revoke: Option<u32>,
    pub(super) grant: Option<u32>,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct DvmDecoder {
    transport_generation: u64,
    epoch: u32,
    sequence: u32,
}

impl DvmDecoder {
    pub(crate) fn consume(&mut self, record: &InputDvmRecordWire) -> DvmOutcome {
        if record.flags == INPUTD_DVM_RECORD_FLAG_RESET
            && record.len == 0
            && record.reserved0 == 0
            && record.transport_generation != 0
        {
            return self.reset();
        }
        if record.flags != 0
            || record.len as usize != INPUTD_DVM_RECORD_BYTES
            || record.reserved0 != 0
            || record.transport_generation == 0
            || !frame_is_well_formed(&record.bytes)
        {
            return DvmOutcome::default();
        }
        if self.transport_generation != 0
            && self.transport_generation != record.transport_generation
        {
            // A generation transition is a revocation barrier. Require a new
            // session marker on a subsequent record; never combine implicit
            // revoke and new policy admission into one ambiguous operation.
            return self.reset();
        }
        let bytes = &record.bytes;
        let kind = bytes[5];
        let epoch = read_be_u32(bytes, 8);
        let sequence = read_be_u32(bytes, 12);
        match kind {
            KIND_SESSION_START
                if epoch != 0 && sequence == 0 && bytes[16..28].iter().all(|&byte| byte == 0) =>
            {
                let revoke_epoch = (self.epoch != 0).then_some(self.epoch);
                self.transport_generation = record.transport_generation;
                self.epoch = epoch;
                self.sequence = 0;
                DvmOutcome::Barrier(DvmSessionBarrier {
                    revoke: revoke_epoch,
                    grant: Some(epoch),
                })
            }
            KIND_KEY
                if epoch != 0
                    && epoch == self.epoch
                    && self.sequence.checked_add(1) == Some(sequence)
                    && bytes[19..28].iter().all(|&byte| byte == 0) =>
            {
                // The frame is authentic and in sequence; a semantically invalid
                // payload is dropped but still consumes its sequence number, or
                // every later valid frame would be rejected as out of order.
                self.sequence = sequence;
                let code = read_be_u16(bytes, 16);
                if code == 0 || code > LINUX_EVDEV_KEY_MAX {
                    return DvmOutcome::default();
                }
                let action = match bytes[18] {
                    0 => INPUT_ACTION_RELEASED,
                    1 => INPUT_ACTION_PRESSED,
                    2 => INPUT_ACTION_REPEATED,
                    _ => return DvmOutcome::default(),
                };
                DvmOutcome::Event(DvmEvent::Key {
                    code: u32::from(code),
                    action,
                })
            }
            KIND_POINTER
                if epoch != 0
                    && epoch == self.epoch
                    && self.sequence.checked_add(1) == Some(sequence)
                    && bytes[25..28].iter().all(|&byte| byte == 0) =>
            {
                self.sequence = sequence;
                if bytes[24] & !POINTER_BUTTON_MASK != 0 {
                    return DvmOutcome::default();
                }
                DvmOutcome::Event(DvmEvent::PointerPacket(InputPointerPacketWire {
                    buttons: bytes[24],
                    reserved0: [0; 3],
                    dx: read_be_i16(bytes, 16),
                    dy: read_be_i16(bytes, 18),
                    wheel_vertical: read_be_i16(bytes, 20),
                    wheel_horizontal: read_be_i16(bytes, 22),
                }))
            }
            KIND_POINTER_POSITION
                if epoch != 0
                    && epoch == self.epoch
                    && self.sequence.checked_add(1) == Some(sequence)
                    && bytes[25..28].iter().all(|&byte| byte == 0) =>
            {
                self.sequence = sequence;
                if bytes[24] & !POINTER_BUTTON_MASK != 0 {
                    return DvmOutcome::default();
                }
                let x = read_be_u16(bytes, 16);
                let y = read_be_u16(bytes, 18);
                if x > POINTER_POSITION_MAX_X || y > POINTER_POSITION_MAX_Y {
                    return DvmOutcome::default();
                }
                DvmOutcome::Event(DvmEvent::PointerPosition(InputPointerPositionWire {
                    buttons: bytes[24],
                    reserved0: [0; 3],
                    x: i32::from(x),
                    y: i32::from(y),
                    wheel_vertical: read_be_i16(bytes, 20),
                    wheel_horizontal: read_be_i16(bytes, 22),
                }))
            }
            KIND_SESSION_END
                if epoch != 0
                    && epoch == self.epoch
                    && self.sequence.checked_add(1) == Some(sequence)
                    && bytes[16..28].iter().all(|&byte| byte == 0) =>
            {
                let outcome = DvmOutcome::Barrier(DvmSessionBarrier {
                    revoke: Some(epoch),
                    grant: None,
                });
                self.epoch = 0;
                self.sequence = 0;
                outcome
            }
            _ => DvmOutcome::default(),
        }
    }

    fn reset(&mut self) -> DvmOutcome {
        let revoke_epoch = (self.epoch != 0).then_some(self.epoch);
        self.transport_generation = 0;
        self.epoch = 0;
        self.sequence = 0;
        DvmOutcome::Barrier(DvmSessionBarrier {
            revoke: revoke_epoch,
            grant: None,
        })
    }
}

fn read_be_u16(bytes: &[u8; INPUTD_DVM_RECORD_BYTES], offset: usize) -> u16 {
    u16::from_be_bytes([bytes[offset], bytes[offset + 1]])
}

fn read_be_i16(bytes: &[u8; INPUTD_DVM_RECORD_BYTES], offset: usize) -> i16 {
    i16::from_be_bytes([bytes[offset], bytes[offset + 1]])
}

fn read_be_u32(bytes: &[u8; INPUTD_DVM_RECORD_BYTES], offset: usize) -> u32 {
    u32::from_be_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn frame_is_well_formed(bytes: &[u8; INPUTD_DVM_RECORD_BYTES]) -> bool {
    bytes[..4] == MAGIC
        && bytes[4] == VERSION
        && bytes[6] == 0
        && bytes[7] == 0
        && read_be_u32(bytes, 28) == crc32(&bytes[..28])
}

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0_u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            let mask = (crc & 1).wrapping_neg() & 0xedb8_8320;
            crc = (crc >> 1) ^ mask;
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0_u32;
    for &byte in bytes {
        crc = (crc >> 8) ^ CRC32_TABLE[((crc ^ u32::from(byte)) & 0xff) as usize];
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(kind: u8, epoch: u32, sequence: u32) -> InputDvmRecordWire {
        let mut wire = InputDvmRecordWire {
            transport_generation: 7,
            len: INPUTD_DVM_RECORD_BYTES as u16,
            ..InputDvmRecordWire::default()
        };
        wire.bytes[..4].copy_from_slice(&MAGIC);
        wire.bytes[4] = VERSION;
        wire.bytes[5] = kind;
        wire.bytes[8..12].copy_from_slice(&epoch.to_be_bytes());
        wire.bytes[12..16].copy_from_slice(&sequence.to_be_bytes());
        let checksum = crc32(&wire.bytes[..28]).to_be_bytes();
        wire.bytes[28..32].copy_from_slice(&checksum);
        wire
    }

    fn start_barrier(epoch: u32) -> DvmOutcome {
        DvmOutcome::Barrier(DvmSessionBarrier {
            revoke: None,
            grant: Some(epoch),
        })
    }

    fn end_barrier(epoch: u32) -> DvmOutcome {
        DvmOutcome::Barrier(DvmSessionBarrier {
            revoke: Some(epoch),
            grant: None,
        })
    }

    #[test]
    fn malformed_reset_flags_do_not_reset_local_session() {
        let mut decoder = DvmDecoder::default();
        assert_eq!(
            decoder.consume(&record(KIND_SESSION_START, 9, 0)),
            start_barrier(9)
        );
        let malformed = InputDvmRecordWire {
            flags: INPUTD_DVM_RECORD_FLAG_RESET | (1 << 7),
            transport_generation: 7,
            ..InputDvmRecordWire::default()
        };
        assert_eq!(decoder.consume(&malformed), DvmOutcome::Ignore);
        assert_eq!(decoder.epoch, 9);
    }

    #[test]
    fn zero_epoch_cannot_inject_events_without_a_session() {
        for kind in [
            KIND_KEY,
            KIND_POINTER,
            KIND_POINTER_POSITION,
            KIND_SESSION_END,
        ] {
            let mut decoder = DvmDecoder::default();
            let mut frame = record(kind, 0, 1);
            if kind == KIND_KEY {
                frame.bytes[16..18].copy_from_slice(&30_u16.to_be_bytes());
                frame.bytes[18] = 1;
                let checksum = crc32(&frame.bytes[..28]).to_be_bytes();
                frame.bytes[28..32].copy_from_slice(&checksum);
            }
            assert_eq!(decoder.consume(&frame), DvmOutcome::default());
            assert_eq!(decoder.sequence, 0);
        }
    }

    #[test]
    fn rejected_frame_does_not_pin_a_fresh_transport_generation() {
        let mut decoder = DvmDecoder::default();
        let rejected = record(KIND_POINTER, 0, 1);
        assert_eq!(decoder.consume(&rejected), DvmOutcome::default());
        assert_eq!(decoder.transport_generation, 0);
        let mut start = record(KIND_SESSION_START, 9, 0);
        start.transport_generation = 8;
        assert_eq!(decoder.consume(&start), start_barrier(9));
    }

    #[test]
    fn session_sequence_and_transport_reset_are_service_owned() {
        let mut decoder = DvmDecoder::default();
        let start = decoder.consume(&record(KIND_SESSION_START, 9, 0));
        assert_eq!(start, start_barrier(9));

        let mut key = record(KIND_KEY, 9, 1);
        key.bytes[16..18].copy_from_slice(&30_u16.to_be_bytes());
        key.bytes[18] = 1;
        let checksum = crc32(&key.bytes[..28]).to_be_bytes();
        key.bytes[28..32].copy_from_slice(&checksum);
        assert!(matches!(
            decoder.consume(&key),
            DvmOutcome::Event(DvmEvent::Key { code: 30, .. })
        ));

        let reset = decoder.consume(&InputDvmRecordWire {
            transport_generation: 7,
            flags: INPUTD_DVM_RECORD_FLAG_RESET,
            ..InputDvmRecordWire::default()
        });
        assert_eq!(reset, end_barrier(9));
    }

    #[test]
    fn in_sequence_frame_with_invalid_payload_does_not_wedge_the_session() {
        let mut decoder = DvmDecoder::default();
        decoder.consume(&record(KIND_SESSION_START, 9, 0));
        let mut bad = record(KIND_KEY, 9, 1);
        bad.bytes[16..18].copy_from_slice(&30_u16.to_be_bytes());
        bad.bytes[18] = 7; // unknown action
        let checksum = crc32(&bad.bytes[..28]).to_be_bytes();
        bad.bytes[28..32].copy_from_slice(&checksum);
        assert_eq!(decoder.consume(&bad), DvmOutcome::Ignore);
        let mut good = record(KIND_KEY, 9, 2);
        good.bytes[16..18].copy_from_slice(&30_u16.to_be_bytes());
        good.bytes[18] = 1;
        let checksum = crc32(&good.bytes[..28]).to_be_bytes();
        good.bytes[28..32].copy_from_slice(&checksum);
        assert!(matches!(decoder.consume(&good), DvmOutcome::Event(_)));
    }

    #[test]
    fn invalid_zero_key_and_pointer_buttons_consume_only_their_sequence() {
        for kind in [KIND_KEY, KIND_POINTER, KIND_POINTER_POSITION] {
            let mut decoder = DvmDecoder::default();
            decoder.consume(&record(KIND_SESSION_START, 9, 0));
            let mut bad = record(kind, 9, 1);
            if kind == KIND_KEY {
                bad.bytes[18] = 1; // code zero is not a key
            } else {
                bad.bytes[24] = 0x80; // outside the five supported buttons
            }
            let checksum = crc32(&bad.bytes[..28]).to_be_bytes();
            bad.bytes[28..32].copy_from_slice(&checksum);
            assert_eq!(decoder.consume(&bad), DvmOutcome::default());
            assert_eq!(decoder.sequence, 1);
            assert_eq!(decoder.epoch, 9);

            let mut good = record(KIND_KEY, 9, 2);
            good.bytes[16..18].copy_from_slice(&30_u16.to_be_bytes());
            good.bytes[18] = 1;
            let checksum = crc32(&good.bytes[..28]).to_be_bytes();
            good.bytes[28..32].copy_from_slice(&checksum);
            assert!(
                matches!(decoder.consume(&good), DvmOutcome::Event(_)),
                "kind={kind}"
            );
            assert_eq!(decoder.sequence, 2);
        }
    }

    #[test]
    fn invalid_checksum_and_cross_generation_record_fail_closed() {
        let mut decoder = DvmDecoder::default();
        let mut start = record(KIND_SESSION_START, 11, 0);
        start.bytes[31] ^= 1;
        assert_eq!(decoder.consume(&start), DvmOutcome::default());

        assert_eq!(
            decoder.consume(&record(KIND_SESSION_START, 11, 0)),
            start_barrier(11)
        );
        let mut next = record(KIND_KEY, 11, 1);
        next.transport_generation = 8;
        let outcome = decoder.consume(&next);
        assert_eq!(outcome, end_barrier(11));
    }

    #[test]
    fn fuzz_corrupt_dvm_input_records_never_panic() {
        let mut rng = 0x517c_c1b7_2722_0a95u64;
        let mut next = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        let mut decoder = DvmDecoder::default();
        for i in 0..2048u64 {
            let mut wire = InputDvmRecordWire {
                transport_generation: (next() % 4) + 1,
                len: ((next() as usize) % (INPUTD_DVM_RECORD_BYTES + 16)) as u16,
                ..InputDvmRecordWire::default()
            };
            for b in &mut wire.bytes {
                *b = next() as u8;
            }
            if i % 4 == 0 {
                wire.bytes[..4].copy_from_slice(&MAGIC);
                wire.bytes[4] = VERSION;
                wire.bytes[5] = (next() % 8) as u8;
                wire.len = INPUTD_DVM_RECORD_BYTES as u16;
                let checksum = crc32(&wire.bytes[..28]).to_be_bytes();
                wire.bytes[28..32].copy_from_slice(&checksum);
            }
            let _ = decoder.consume(&wire);
        }
    }
}

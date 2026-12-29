//! Wire framing shared with the PE `ntdll` client.
//!
//! - **Owner:** `winsrvd`; the layout is Wine's `server_protocol.h` (generated
//!   offsets in `wire/generated.rs`), preceded once per connection by a hello.
//! - **Boundary:** a request is `REQUEST_MAX_SIZE` fixed bytes (header +
//!   struct) followed by `request_size` data bytes; a reply is
//!   `REPLY_MAX_SIZE` fixed bytes followed by `reply_size` data bytes.
//! - **Lifecycle:** one hello per connection, then request/reply pairs until the
//!   connection closes; no state outlives the connection.
//! - **Concurrency:** pure functions over byte slices, no shared state.
//! - **Failure:** a request larger than `MAX_REQUEST_DATA`, a request id past
//!   `REQUEST_COUNT` or a bad hello closes the connection; the server never
//!   guesses at a malformed stream.
//! - **Forbidden:** reading past the declared request size, accepting a hello
//!   with a zero thread id, and an unbounded request.
//! - **Evidence:** `validator:winsrvd-session-ingress` and the tests below.
pub mod generated;

pub use generated::{REPLY_MAX_SIZE, REQUEST_COUNT, REQUEST_MAX_SIZE, REQUEST_NAMES};

pub const HELLO_MAGIC: u32 = 0x5652_5357; // "WSRV"
pub const HELLO_LEN: usize = 16;
pub const HELLO_REPLY_LEN: usize = 8;
/// Largest variable-size request payload. Wine's own limit is far larger; the
/// window system never needs more than a clipboard text or a class name.
pub const MAX_REQUEST_DATA: usize = 1 << 20;

pub const STATUS_SUCCESS: u32 = 0;
pub const STATUS_NOT_IMPLEMENTED: u32 = 0xC000_0002;
pub const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
pub const STATUS_INVALID_HANDLE: u32 = 0xC000_0008;
pub const STATUS_NO_MEMORY: u32 = 0xC000_0017;
pub const STATUS_OBJECT_NAME_COLLISION: u32 = 0xC000_0035;
pub const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;

#[derive(Debug, Eq, PartialEq)]
pub struct Hello {
    pub tid: u32,
}

#[inline]
pub(crate) fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let b = bytes.get(offset..end)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[inline]
pub(crate) fn read_i32_le(bytes: &[u8], offset: usize) -> Option<i32> {
    read_u32_le(bytes, offset).map(|v| v as i32)
}

#[inline]
pub(crate) fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let b = bytes.get(offset..end)?;
    Some(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
}

/// `{magic, protocol version, tid, reserved}`; `None` when it is not ours.
pub fn parse_hello(raw: &[u8; HELLO_LEN]) -> Option<Hello> {
    let word = |at: usize| read_u32_le(raw, at);
    (word(0) == Some(HELLO_MAGIC)
        && word(4) == Some(generated::SERVER_PROTOCOL_VERSION)
        && word(8).is_some_and(|tid| tid != 0)
        && word(12) == Some(0))
        .then_some(Hello { tid: word(8)? })
}

pub fn hello_reply(status: u32) -> [u8; HELLO_REPLY_LEN] {
    let mut out = [0; HELLO_REPLY_LEN];
    out[0..4].copy_from_slice(&status.to_le_bytes());
    out[4..8].copy_from_slice(&generated::SERVER_PROTOCOL_VERSION.to_le_bytes());
    out
}

/// One decoded request. `fixed` is the whole 64-byte header+struct.
pub struct Request<'a> {
    pub id: u32,
    pub reply_size: u32,
    pub fixed: &'a [u8; REQUEST_MAX_SIZE],
    pub data: &'a [u8],
}

impl Request<'_> {
    pub fn u32_at(&self, offset: usize) -> u32 {
        read_u32_le(self.fixed, offset).unwrap_or_else(|| {
            debug_assert!(false, "request fixed u32 offset out of bounds");
            0
        })
    }
    pub fn u64_at(&self, offset: usize) -> u64 {
        read_u64_le(self.fixed, offset).unwrap_or_else(|| {
            debug_assert!(false, "request fixed u64 offset out of bounds");
            0
        })
    }
}

/// A reply under construction: fixed fields plus optional variable data.
pub struct Reply {
    pub error: u32,
    pub fixed: [u8; REPLY_MAX_SIZE],
    pub data: Vec<u8>,
}

impl Reply {
    pub fn status(error: u32) -> Self {
        Self { error, fixed: [0; REPLY_MAX_SIZE], data: Vec::new() }
    }
    pub fn set_u32(&mut self, offset: usize, value: u32) {
        self.fixed[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    pub fn set_u64(&mut self, offset: usize, value: u64) {
        self.fixed[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    /// Serialises the reply; the data is cut to what the client asked for.
    pub fn encode(mut self, max_reply_data: u32, out: &mut Vec<u8>) {
        self.data.truncate(max_reply_data as usize);
        self.fixed[0..4].copy_from_slice(&self.error.to_le_bytes());
        self.fixed[4..8].copy_from_slice(&(self.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.fixed);
        out.extend_from_slice(&self.data);
    }
}

/// What the head of an input buffer holds.
#[derive(Debug, Eq, PartialEq)]
pub enum Frame {
    /// Not enough bytes yet.
    Incomplete,
    /// A complete request of this total length (fixed part + data).
    Complete(usize),
    /// Malformed; the connection must be closed.
    Invalid,
}

pub fn frame_request(buf: &[u8]) -> Frame {
    if buf.len() < REQUEST_MAX_SIZE {
        return Frame::Incomplete;
    }
    let (Some(id), Some(request_size)) = (read_u32_le(buf, 0), read_u32_le(buf, 4)) else {
        return Frame::Invalid;
    };
    let request_size = request_size as usize;
    if id as usize >= REQUEST_COUNT || request_size > MAX_REQUEST_DATA {
        return Frame::Invalid;
    }
    let total = REQUEST_MAX_SIZE + request_size;
    if buf.len() < total { Frame::Incomplete } else { Frame::Complete(total) }
}

pub fn decode_request(frame: &[u8]) -> Option<Request<'_>> {
    let fixed: &[u8; REQUEST_MAX_SIZE] = frame.get(..REQUEST_MAX_SIZE)?.try_into().ok()?;
    Some(Request {
        id: read_u32_le(fixed, 0)?,
        reply_size: read_u32_le(fixed, 8)?,
        fixed,
        data: frame.get(REQUEST_MAX_SIZE..)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_requires_magic_version_tid() {
        let mut raw = [0u8; HELLO_LEN];
        raw[0..4].copy_from_slice(&HELLO_MAGIC.to_le_bytes());
        raw[4..8].copy_from_slice(&generated::SERVER_PROTOCOL_VERSION.to_le_bytes());
        raw[8..12].copy_from_slice(&42u32.to_le_bytes());
        assert_eq!(parse_hello(&raw), Some(Hello { tid: 42 }));
        raw[8..12].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(parse_hello(&raw), None);
        raw[8..12].copy_from_slice(&42u32.to_le_bytes());
        raw[4] ^= 1;
        assert_eq!(parse_hello(&raw), None);
    }

    #[test]
    fn framing_waits_then_completes_and_rejects_oversize() {
        let mut buf = vec![0u8; REQUEST_MAX_SIZE - 1];
        assert_eq!(frame_request(&buf), Frame::Incomplete);
        buf.push(0);
        buf[4..8].copy_from_slice(&5u32.to_le_bytes());
        assert_eq!(frame_request(&buf), Frame::Incomplete);
        buf.extend_from_slice(&[1; 5]);
        assert_eq!(frame_request(&buf), Frame::Complete(REQUEST_MAX_SIZE + 5));
        buf[4..8].copy_from_slice(&(MAX_REQUEST_DATA as u32 + 1).to_le_bytes());
        assert_eq!(frame_request(&buf), Frame::Invalid);
        buf[4..8].copy_from_slice(&0u32.to_le_bytes());
        buf[0..4].copy_from_slice(&(REQUEST_COUNT as u32).to_le_bytes());
        assert_eq!(frame_request(&buf), Frame::Invalid);
    }

    #[test]
    fn reply_truncates_data_to_client_limit() {
        let mut reply = Reply::status(STATUS_SUCCESS);
        reply.data = vec![7; 10];
        let mut out = Vec::new();
        reply.encode(4, &mut out);
        assert_eq!(out.len(), REPLY_MAX_SIZE + 4);
        assert_eq!(&out[4..8], &4u32.to_le_bytes());
    }

    #[test]
    fn fuzz_wire_decoders_never_panic_on_corrupt_frames() {
        let mut rng = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        let mut hello = [0u8; HELLO_LEN];
        let mut frame = vec![0u8; REQUEST_MAX_SIZE + 512];
        for _ in 0..1024 {
            for b in &mut hello {
                *b = next() as u8;
            }
            let _ = parse_hello(&hello);
            let len = (next() as usize) % (frame.len() + 1);
            for b in &mut frame[..len] {
                *b = next() as u8;
            }
            match frame_request(&frame[..len]) {
                Frame::Complete(n) => {
                    assert!(n >= REQUEST_MAX_SIZE && n <= len);
                    assert!(decode_request(&frame[..n]).is_some());
                }
                Frame::Incomplete | Frame::Invalid => {
                    let _ = decode_request(&frame[..len]);
                }
            }
        }
    }
}

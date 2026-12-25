//! One client connection: stream decoding, identity and reply queueing,
//! independent of the socket so it is unit-testable.
//!
//! - **Owner:** `winsrvd` owns one `Conn` per accepted client, with its input
//!   buffer, attached thread id and queued reply bytes.
//! - **Boundary:** Every byte is untrusted; the hello and each frame are
//!   validated by `wire` before a handler sees a request.
//! - **Lifecycle:** Created at accept with the kernel-recorded pid, attached by
//!   the first valid hello, released by `closed`.
//! - **Concurrency:** Driven only from the single event-loop thread.
//! - **Failure:** A bad hello, a bad frame or an output queue past
//!   `MAX_OUT_BYTES` returns a `Close` reason and the caller drops the client.
//! - **Forbidden:** Dispatching before a valid hello, an unbounded output queue,
//!   and a client-supplied pid.
//! - **Evidence:** `validator:winsrvd-session-ingress` and the tests below.
use crate::handlers::{self, Ctx};
use crate::wire::{self, Frame};

pub const MAX_OUT_BYTES: usize = 4 << 20;
const OUT_COMPACT_HEAD: usize = MAX_OUT_BYTES / 4;

#[derive(Debug, Eq, PartialEq)]
pub enum Close {
    BadHello,
    BadFrame,
    OutputOverflow,
}

pub struct Conn {
    pub pid: u32,
    pub tid: Option<u32>,
    input: Vec<u8>,
    input_head: usize,
    output: Vec<u8>,
    output_head: usize,
}

impl Conn {
    pub fn new(pid: u32) -> Self {
        Self {
            pid,
            tid: None,
            input: Vec::new(),
            input_head: 0,
            output: Vec::new(),
            output_head: 0,
        }
    }

    pub fn append_input(&mut self, bytes: &[u8]) {
        // Called only once the buffered prefix is incomplete. Compact then,
        // not every bounded dispatch slice of a burst already in memory.
        if self.input_head != 0 {
            self.input.drain(..self.input_head);
            self.input_head = 0;
        }
        self.input.extend_from_slice(bytes);
    }

    pub fn has_input_work(&self) -> bool {
        let rest = &self.input[self.input_head..];
        if self.tid.is_none() {
            rest.len() >= wire::HELLO_LEN
        } else {
            // Invalid is work too; retire it even if the socket is now idle.
            !matches!(wire::frame_request(rest), Frame::Incomplete)
        }
    }

    pub fn pending_output(&self) -> &[u8] {
        &self.output[self.output_head..]
    }

    pub fn consume_output(&mut self, count: usize) {
        debug_assert!(count <= self.pending_output().len());
        self.output_head += count;
        if self.output_head == self.output.len() {
            self.output.clear();
            self.output_head = 0;
        }
    }

    /// Dispatches at most `budget` buffered frames (counting the hello).
    /// A partial frame stays buffered until more socket bytes arrive.
    pub fn dispatch(&mut self, ctx: &mut Ctx, budget: usize) -> Result<usize, Close> {
        let mut dispatched = 0;
        while dispatched < budget {
            let rest = &self.input[self.input_head..];
            let consumed = match self.tid {
                None => {
                    let Some(raw) = rest.first_chunk::<{ wire::HELLO_LEN }>() else { break; };
                    let Some(hello) = wire::parse_hello(raw) else {
                        self.output.extend_from_slice(&wire::hello_reply(wire::STATUS_INVALID_PARAMETER));
                        return Err(Close::BadHello);
                    };
                    self.tid = Some(hello.tid);
                    ctx.thread_attached(self.pid, hello.tid);
                    self.output.extend_from_slice(&wire::hello_reply(wire::STATUS_SUCCESS));
                    wire::HELLO_LEN
                }
                Some(tid) => match wire::frame_request(rest) {
                    Frame::Incomplete => break,
                    Frame::Invalid => return Err(Close::BadFrame),
                    Frame::Complete(total) => {
                        let Some(request) = wire::decode_request(&rest[..total]) else {
                            return Err(Close::BadFrame);
                        };
                        let reply_size = request.reply_size;
                        let reply = handlers::dispatch(ctx, self.pid, tid, &request);
                        // Keep prefix slack bounded even for a connection
                        // that never quite drains. Normal short writes only
                        // advance the head, without copying their tail.
                        if self.output_head >= OUT_COMPACT_HEAD {
                            self.output.drain(..self.output_head);
                            self.output_head = 0;
                        }
                        reply.encode(reply_size, &mut self.output);
                        total
                    }
                },
            };
            self.input_head += consumed;
            dispatched += 1;
            if self.pending_output().len() > MAX_OUT_BYTES {
                return Err(Close::OutputOverflow);
            }
        }
        if self.input_head == self.input.len() {
            self.input.clear();
            self.input_head = 0;
        }
        Ok(dispatched)
    }

    #[cfg(test)]
    fn feed(&mut self, bytes: &[u8], ctx: &mut Ctx) -> Result<(), Close> {
        self.append_input(bytes);
        self.dispatch(ctx, usize::MAX).map(|_| ())
    }

    /// Releases what this connection owned.
    pub fn closed(&mut self, ctx: &mut Ctx) {
        if let Some(tid) = self.tid.take() {
            ctx.thread_detached(self.pid, tid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::generated as g;

    fn hello(tid: u32) -> Vec<u8> {
        let mut raw = Vec::new();
        raw.extend_from_slice(&wire::HELLO_MAGIC.to_le_bytes());
        raw.extend_from_slice(&g::SERVER_PROTOCOL_VERSION.to_le_bytes());
        raw.extend_from_slice(&tid.to_le_bytes());
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw
    }

    fn request(id: u32, reply_size: u32) -> Vec<u8> {
        let mut raw = vec![0u8; wire::REQUEST_MAX_SIZE];
        raw[0..4].copy_from_slice(&id.to_le_bytes());
        raw[8..12].copy_from_slice(&reply_size.to_le_bytes());
        raw
    }

    #[test]
    fn unlisted_request_is_refused_not_faked() {
        let mut ctx = Ctx::for_test();
        let mut conn = Conn::new(9);
        let mut stream = hello(3);
        stream.extend(request(g::REQ_d3dkmt_object_create, 0));
        conn.feed(&stream, &mut ctx).unwrap();
        assert_eq!(&conn.output[0..4], &wire::STATUS_SUCCESS.to_le_bytes());
        let reply = &conn.output[wire::HELLO_REPLY_LEN..];
        assert_eq!(&reply[0..4], &wire::STATUS_NOT_IMPLEMENTED.to_le_bytes());
    }

    #[test]
    fn bytes_may_arrive_in_pieces() {
        let mut ctx = Ctx::for_test();
        let mut conn = Conn::new(9);
        let mut stream = hello(3);
        stream.extend(request(g::REQ_get_desktop_window, 0));
        for byte in &stream {
            conn.feed(std::slice::from_ref(byte), &mut ctx).unwrap();
        }
        assert_eq!(conn.output.len(), wire::HELLO_REPLY_LEN + wire::REPLY_MAX_SIZE);
    }

    #[test]
    fn a_client_that_never_reads_is_closed_at_the_output_bound() {
        let mut ctx = Ctx::for_test();
        let mut conn = Conn::new(9);
        let mut stream = hello(3);
        let requests = MAX_OUT_BYTES / wire::REPLY_MAX_SIZE + 2;
        for _ in 0..requests {
            stream.extend(request(g::REQ_get_desktop_window, 0));
        }
        assert_eq!(conn.feed(&stream, &mut ctx), Err(Close::OutputOverflow));
    }

    #[test]
    fn incomplete_frame_is_not_runnable_but_buffered_invalid_frame_is() {
        let mut ctx = Ctx::for_test();
        let mut conn = Conn::new(9);
        let mut stream = hello(3);
        let bad = request(u32::MAX, 0);
        stream.extend_from_slice(&bad[..bad.len() - 1]);
        conn.append_input(&stream);
        assert_eq!(conn.dispatch(&mut ctx, 1), Ok(1));
        assert!(!conn.has_input_work());
        conn.append_input(&bad[bad.len() - 1..]);
        assert!(conn.has_input_work());
        assert_eq!(conn.dispatch(&mut ctx, 1), Err(Close::BadFrame));
    }

    #[test]
    fn bad_hello_closes() {
        let mut ctx = Ctx::for_test();
        let mut conn = Conn::new(9);
        let mut bad = hello(3);
        bad[0] ^= 0xff;
        assert_eq!(conn.feed(&bad, &mut ctx), Err(Close::BadHello));
    }
}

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
    pub output: Vec<u8>,
}

impl Conn {
    pub fn new(pid: u32) -> Self {
        Self { pid, tid: None, input: Vec::new(), output: Vec::new() }
    }

    /// Consumes `bytes` from the socket; decodes every complete frame.
    pub fn feed(&mut self, bytes: &[u8], ctx: &mut Ctx) -> Result<(), Close> {
        self.input.extend_from_slice(bytes);
        let mut consumed = 0;
        loop {
            let rest = &self.input[consumed..];
            if self.tid.is_none() {
                if rest.len() < wire::HELLO_LEN {
                    break;
                }
                let raw: &[u8; wire::HELLO_LEN] = rest[..wire::HELLO_LEN].try_into().unwrap();
                let Some(hello) = wire::parse_hello(raw) else {
                    self.output.extend_from_slice(&wire::hello_reply(wire::STATUS_INVALID_PARAMETER));
                    return Err(Close::BadHello);
                };
                self.tid = Some(hello.tid);
                ctx.thread_attached(self.pid, hello.tid);
                self.output.extend_from_slice(&wire::hello_reply(wire::STATUS_SUCCESS));
                consumed += wire::HELLO_LEN;
                continue;
            }
            match wire::frame_request(rest) {
                Frame::Incomplete => break,
                Frame::Invalid => return Err(Close::BadFrame),
                Frame::Complete(total) => {
                    let request = wire::decode_request(&rest[..total]);
                    let reply_size = request.reply_size;
                    let reply = handlers::dispatch(ctx, self.pid, self.tid.unwrap(), &request);
                    reply.encode(reply_size, &mut self.output);
                    consumed += total;
                }
            }
            if self.output.len() > MAX_OUT_BYTES {
                return Err(Close::OutputOverflow);
            }
        }
        self.input.drain(..consumed);
        Ok(())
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
    fn bad_hello_closes() {
        let mut ctx = Ctx::for_test();
        let mut conn = Conn::new(9);
        let mut bad = hello(3);
        bad[0] ^= 0xff;
        assert_eq!(conn.feed(&bad, &mut ctx), Err(Close::BadHello));
    }
}

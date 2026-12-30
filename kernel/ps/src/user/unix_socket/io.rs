//! `AF_UNIX` stream, seqpacket, and datagram send/receive paths.
//!
//! - **Owner:** `kernel-ps` owns per-queue buffering, `PageLease` accounting,
//!   credentials capture, `SCM_RIGHTS` transfer, and wake publication.
//! - **Boundary:** Enforces `UNIX_MAX_SCM_RIGHTS`, `UNIX_MAX_QUEUED_MESSAGES`,
//!   `max_bytes`, and sender Job page quotas; `PassedHandle`s return to caller
//!   on error without leaking or dropping under locks.
//! - **Lifecycle:** Queued messages hold `PageLease` until dequeued or drained.
//! - **Concurrency:** Endpoint lock drops before channel lock or peer lookup;
//!   `UnixSocketNamespace` is never held across `LocalFdObject`.
//! - **Failure:** Full queues return `WouldBlock` / `PeerWouldBlock`; missing
//!   buffers or empty queues fail explicitly without panicking.
//! - **Forbidden:** Holding two `LocalFdObject` locks, dropping `PassedHandle`
//!   under a lock, or panicking on queue/buffer edge conditions.
//! - **Evidence:** `userspace-wait-set`, `vfs-open-description`.

use alloc::vec::Vec;

use super::{
    EndpointRole, SendBuffer, UNIX_MAX_BUF_SIZE, UNIX_MAX_QUEUED_MESSAGES, UNIX_MAX_SCM_RIGHTS,
    UnixAddress, UnixNamespaceKey, UnixQueuedMessage, UnixReceivedMessage, UnixRecvIntoOutcome,
    UnixSendOutcome, UnixSocketError, UnixSocketHandle, UnixSocketType, namespace_lookup,
    pages_for_bytes,
};
use crate::user::local_wait::LocalWake;
use crate::user::page_lease::PageLease;
use crate::user::socket::{PassedHandle, SocketCredentials};

impl UnixSocketHandle {
    pub fn try_send(
        &self,
        data: &[u8],
        rights: Vec<PassedHandle>,
        creds: SocketCredentials,
        target_key: Option<&UnixNamespaceKey>,
    ) -> Result<UnixSendOutcome, (UnixSocketError, Vec<PassedHandle>)> {
        self.try_send_core(SendBuffer::Borrowed(data), rights, creds, target_key)
    }

    /// Sends from an already heap-allocated payload when `owned_buf` is `Some`,
    /// transferring its allocation directly into the peer queue when the entire
    /// message fits as a standalone chunk (avoiding a second copy and alloc).
    /// On error, coalescing, or partial stream write, `owned_buf` remains `Some`.
    pub fn try_send_owned(
        &self,
        owned_buf: &mut Option<Vec<u8>>,
        sent_offset: usize,
        rights: Vec<PassedHandle>,
        creds: SocketCredentials,
        target_key: Option<&UnixNamespaceKey>,
    ) -> Result<UnixSendOutcome, (UnixSocketError, Vec<PassedHandle>)> {
        let Some(bytes) = owned_buf.as_deref().and_then(|buf| buf.get(sent_offset..)) else {
            return Err((UnixSocketError::InvalidArgument, rights));
        };
        let data = if sent_offset == 0 {
            SendBuffer::Owned(owned_buf)
        } else {
            SendBuffer::Borrowed(bytes)
        };
        self.try_send_core(data, rights, creds, target_key)
    }

    fn try_send_core(
        &self,
        data: SendBuffer<'_>,
        rights: Vec<PassedHandle>,
        creds: SocketCredentials,
        target_key: Option<&UnixNamespaceKey>,
    ) -> Result<UnixSendOutcome, (UnixSocketError, Vec<PassedHandle>)> {
        if rights.len() > UNIX_MAX_SCM_RIGHTS {
            return Err((UnixSocketError::InvalidArgument, rights));
        }

        if self.endpoint.socket_type == UnixSocketType::Dgram {
            let bytes = match data.bytes() {
                Ok(bytes) => bytes,
                Err(err) => return Err((err, rights)),
            };
            return self.try_send_dgram(bytes, rights, creds, target_key);
        }

        if target_key.is_some() {
            return Err((UnixSocketError::OperationNotSupported, rights));
        }

        let (channel, side) = {
            let state = self.endpoint.state.lock();
            match &state.role {
                EndpointRole::Connected { channel, side, .. } => (channel.clone(), *side),
                _ => return Err((UnixSocketError::NotConnected, rights)),
            }
        };

        let mut ch = channel.state.lock();
        let socket_type = ch.socket_type;
        let peer_side = 1 - side;
        if ch.sides[side].shut_wr || ch.sides[peer_side].closed || ch.sides[peer_side].shut_rd {
            return Err((UnixSocketError::BrokenPipe, rights));
        }

        let max_bytes = ch.sides[peer_side].max_bytes;
        let data_len = match data.bytes() {
            Ok(bytes) => bytes.len(),
            Err(err) => return Err((err, rights)),
        };
        if socket_type == UnixSocketType::SeqPacket {
            if data_len > max_bytes {
                return Err((UnixSocketError::MessageTooLong, rights));
            }
            if ch.sides[peer_side].queued_bytes.saturating_add(data_len) > max_bytes
                && ch.sides[peer_side].queued_bytes > 0
            {
                let observed = ch.sides[side].generation;
                return Err((
                    UnixSocketError::WouldBlock {
                        generation: observed,
                    },
                    rights,
                ));
            }
            if ch.sides[peer_side].recv_queue.len() >= UNIX_MAX_QUEUED_MESSAGES {
                let observed = ch.sides[side].generation;
                return Err((
                    UnixSocketError::WouldBlock {
                        generation: observed,
                    },
                    rights,
                ));
            }
            let Some(lease) =
                PageLease::acquire(self.endpoint.charge_group, pages_for_bytes(data_len))
            else {
                return Err((UnixSocketError::NoBufferSpace, rights));
            };
            let owned = match data.into_chunk(data_len, &mut ch.sides[peer_side]) {
                Ok(chunk) => chunk,
                Err(err) => return Err((err, rights)),
            };
            ch.sides[peer_side].queued_bytes =
                ch.sides[peer_side].queued_bytes.saturating_add(owned.len());
            ch.sides[peer_side].recv_queue.push_back(UnixQueuedMessage {
                data: owned,
                lease,
                offset: 0,
                rights,
                creds: Some(creds),
                sender_addr: UnixAddress::Unnamed,
            });
            let wake = ch.sides[peer_side].bump_in();
            return Ok(UnixSendOutcome {
                bytes: data_len,
                wake: Some(wake),
            });
        }

        // SOCK_STREAM
        if data_len == 0 && rights.is_empty() {
            return Ok(UnixSendOutcome {
                bytes: 0,
                wake: None,
            });
        }
        let avail = max_bytes.saturating_sub(ch.sides[peer_side].queued_bytes);
        if avail == 0 && data_len != 0 {
            let observed = ch.sides[side].generation;
            return Err((
                UnixSocketError::WouldBlock {
                    generation: observed,
                },
                rights,
            ));
        }
        let take = data_len.min(avail);
        // Plain bytes extend the tail chunk (the receiver merges equal-creds
        // chunks anyway), so many small writes bill by bytes, not one page each.
        if rights.is_empty() && take > 0 {
            let queue = &mut ch.sides[peer_side].recv_queue;
            if let Some(tail) = queue.back_mut() {
                if tail.rights.is_empty()
                    && tail.creds == Some(creds)
                    && tail.sender_addr == UnixAddress::Unnamed
                    && tail.data.len().saturating_add(take) <= UNIX_MAX_BUF_SIZE
                {
                    let new_len = tail.data.len() + take;
                    if tail.data.try_reserve(take).is_err() {
                        return Err((UnixSocketError::NoMemory, rights));
                    }
                    if !tail.lease.resize(pages_for_bytes(new_len)) {
                        return Err((UnixSocketError::NoBufferSpace, rights));
                    }
                    let bytes = match data.bytes() {
                        Ok(bytes) => bytes,
                        Err(err) => return Err((err, rights)),
                    };
                    tail.data.extend_from_slice(&bytes[..take]);
                    ch.sides[peer_side].queued_bytes =
                        ch.sides[peer_side].queued_bytes.saturating_add(take);
                    let wake = ch.sides[peer_side].bump_in();
                    return Ok(UnixSendOutcome {
                        bytes: take,
                        wake: Some(wake),
                    });
                }
            }
        }
        if ch.sides[peer_side].recv_queue.len() >= UNIX_MAX_QUEUED_MESSAGES {
            let observed = ch.sides[side].generation;
            return Err((
                UnixSocketError::WouldBlock {
                    generation: observed,
                },
                rights,
            ));
        }
        let Some(lease) = PageLease::acquire(self.endpoint.charge_group, pages_for_bytes(take))
        else {
            return Err((UnixSocketError::NoBufferSpace, rights));
        };
        let owned = match data.into_chunk(take, &mut ch.sides[peer_side]) {
            Ok(chunk) => chunk,
            Err(err) => return Err((err, rights)),
        };
        ch.sides[peer_side].queued_bytes = ch.sides[peer_side].queued_bytes.saturating_add(take);
        ch.sides[peer_side].recv_queue.push_back(UnixQueuedMessage {
            data: owned,
            lease,
            offset: 0,
            rights,
            creds: Some(creds),
            sender_addr: UnixAddress::Unnamed,
        });
        let wake = ch.sides[peer_side].bump_in();
        Ok(UnixSendOutcome {
            bytes: take,
            wake: Some(wake),
        })
    }

    fn try_send_dgram(
        &self,
        data: &[u8],
        rights: Vec<PassedHandle>,
        creds: SocketCredentials,
        target_key: Option<&UnixNamespaceKey>,
    ) -> Result<UnixSendOutcome, (UnixSocketError, Vec<PassedHandle>)> {
        let (sender_addr, default_peer, shut_wr) = {
            let state = self.endpoint.state.lock();
            match &state.role {
                EndpointRole::Dgram { peer, shut_wr, .. } => {
                    (state.bound_addr.clone(), peer.clone(), *shut_wr)
                }
                _ => return Err((UnixSocketError::InvalidArgument, rights)),
            }
        };
        if shut_wr {
            return Err((UnixSocketError::BrokenPipe, rights));
        }
        let target = if let Some(key) = target_key {
            match namespace_lookup(key) {
                Some(ep) => ep,
                None => return Err((UnixSocketError::ConnectionRefused, rights)),
            }
        } else if let Some(weak) = default_peer {
            match weak.upgrade() {
                Some(ep) => ep,
                None => return Err((UnixSocketError::ConnectionRefused, rights)),
            }
        } else {
            return Err((UnixSocketError::DestinationRequired, rights));
        };
        if target.socket_type != UnixSocketType::Dgram {
            return Err((UnixSocketError::ConnectionRefused, rights));
        }
        let Some(lease) =
            PageLease::acquire(self.endpoint.charge_group, pages_for_bytes(data.len()))
        else {
            return Err((UnixSocketError::NoBufferSpace, rights));
        };
        let mut owned = Vec::new();
        if owned.try_reserve_exact(data.len()).is_err() {
            return Err((UnixSocketError::NoMemory, rights));
        }
        owned.extend_from_slice(data);

        let mut t = target.state.lock();
        let max_bytes = t.options.rcvbuf;
        if owned.len() > max_bytes {
            return Err((UnixSocketError::MessageTooLong, rights));
        }
        let EndpointRole::Dgram {
            recv_queue,
            queued_bytes,
            shut_rd,
            generation,
            in_generation,
            ..
        } = &mut t.role
        else {
            return Err((UnixSocketError::ConnectionRefused, rights));
        };
        if *shut_rd {
            return Err((UnixSocketError::BrokenPipe, rights));
        }
        if (queued_bytes.saturating_add(owned.len()) > max_bytes && *queued_bytes > 0)
            || recv_queue.len() >= UNIX_MAX_QUEUED_MESSAGES
        {
            let observed = *generation;
            return Err((
                UnixSocketError::PeerWouldBlock {
                    token: target.description.token(),
                    generation: observed,
                },
                rights,
            ));
        }
        *queued_bytes = queued_bytes.saturating_add(owned.len());
        recv_queue.push_back(UnixQueuedMessage {
            data: owned,
            lease,
            offset: 0,
            rights,
            creds: Some(creds),
            sender_addr,
        });
        *generation = generation.saturating_add(1);
        *in_generation = in_generation.saturating_add(1);
        let wake = LocalWake {
            token: target.description.token(),
            generation: *generation,
        };
        Ok(UnixSendOutcome {
            bytes: data.len(),
            wake: Some(wake),
        })
    }

    pub fn try_recv(
        &self,
        max_len: usize,
        peek: bool,
    ) -> Result<UnixReceivedMessage, UnixSocketError> {
        if self.endpoint.socket_type == UnixSocketType::Dgram {
            return self.try_recv_dgram(max_len, peek);
        }

        let (channel, side) = {
            let state = self.endpoint.state.lock();
            match &state.role {
                EndpointRole::Connected { channel, side, .. } => (channel.clone(), *side),
                _ => return Err(UnixSocketError::NotConnected),
            }
        };

        let mut peek_buf: Vec<u8> = Vec::new();
        let mut ch = loop {
            let ch = channel.state.lock();
            if peek && ch.socket_type == UnixSocketType::SeqPacket {
                if let Some(front) = ch.sides[side].recv_queue.front() {
                    let copy_len = front.data.len().min(max_len);
                    if peek_buf.capacity() < copy_len {
                        drop(ch);
                        if peek_buf
                            .try_reserve_exact(copy_len.saturating_sub(peek_buf.len()))
                            .is_err()
                        {
                            return Err(UnixSocketError::NoMemory);
                        }
                        continue;
                    }
                }
            }
            break ch;
        };
        let socket_type = ch.socket_type;
        let peer_side = 1 - side;
        let peer_closed_or_shut = ch.sides[peer_side].closed || ch.sides[peer_side].shut_wr;
        let self_shut_rd = ch.sides[side].shut_rd;

        if ch.sides[side].recv_queue.is_empty() {
            if self_shut_rd || peer_closed_or_shut {
                return Ok(UnixReceivedMessage {
                    data: Vec::new(),
                    original_len: 0,
                    rights: Vec::new(),
                    creds: None,
                    sender_addr: UnixAddress::Unnamed,
                    wake: None,
                });
            }
            return Err(UnixSocketError::WouldBlock {
                generation: ch.sides[side].generation,
            });
        }

        if socket_type == UnixSocketType::SeqPacket {
            let msg = if peek {
                let Some(front) = ch.sides[side].recv_queue.front() else {
                    return Err(UnixSocketError::WouldBlock {
                        generation: ch.sides[side].generation,
                    });
                };
                let copy_len = front.data.len().min(max_len);
                peek_buf.clear();
                peek_buf.extend_from_slice(&front.data[..copy_len]);
                let original_len = front.data.len();
                let creds = if ch.sides[side].passcred {
                    front.creds
                } else {
                    None
                };
                drop(ch);
                return Ok(UnixReceivedMessage {
                    data: peek_buf,
                    original_len,
                    rights: Vec::new(),
                    creds,
                    sender_addr: UnixAddress::Unnamed,
                    wake: None,
                });
            } else {
                let Some(msg) = ch.sides[side].recv_queue.pop_front() else {
                    return Err(UnixSocketError::WouldBlock {
                        generation: ch.sides[side].generation,
                    });
                };
                msg
            };
            let orig_len = msg.data.len();
            ch.sides[side].queued_bytes = ch.sides[side].queued_bytes.saturating_sub(orig_len);
            let copy_len = orig_len.min(max_len);
            let mut data = msg.data;
            data.truncate(copy_len);
            let creds = if ch.sides[side].passcred {
                msg.creds
            } else {
                None
            };
            let wake = ch.sides[peer_side].bump_out();
            return Ok(UnixReceivedMessage {
                data,
                original_len: orig_len,
                rights: msg.rights,
                creds,
                sender_addr: UnixAddress::Unnamed,
                wake: Some(wake),
            });
        }

        // SOCK_STREAM
        let passcred = ch.sides[side].passcred;
        let mut out = Vec::new();
        let mut rights = Vec::new();
        let mut creds = None;
        let mut remaining = max_len;

        if peek {
            for chunk in &ch.sides[side].recv_queue {
                if remaining == 0 {
                    break;
                }
                if !out.is_empty() && (!chunk.rights.is_empty() || (passcred && chunk.creds != creds))
                {
                    break;
                }
                if creds.is_none() && passcred {
                    creds = chunk.creds;
                }
                let avail = chunk.remaining();
                let take = avail.min(remaining);
                out.extend_from_slice(&chunk.data[chunk.offset..chunk.offset + take]);
                remaining -= take;
                if !chunk.rights.is_empty() {
                    break;
                }
            }
            let len = out.len();
            return Ok(UnixReceivedMessage {
                data: out,
                original_len: len,
                rights: Vec::new(),
                creds,
                sender_addr: UnixAddress::Unnamed,
                wake: None,
            });
        }

        while let Some(front) = ch.sides[side].recv_queue.front_mut() {
            if !out.is_empty() && (!front.rights.is_empty() || (passcred && front.creds != creds)) {
                break;
            }
            if creds.is_none() && passcred {
                creds = front.creds;
            }
            if rights.is_empty() && !front.rights.is_empty() {
                rights = core::mem::take(&mut front.rights);
            }
            let avail = front.remaining();
            let take = avail.min(remaining);
            if take > 0 {
                out.extend_from_slice(&front.data[front.offset..front.offset + take]);
                front.offset += take;
                remaining -= take;
            }
            let empty = front.remaining() == 0;
            ch.sides[side].queued_bytes = ch.sides[side].queued_bytes.saturating_sub(take);
            if empty {
                if let Some(popped) = ch.sides[side].recv_queue.pop_front() {
                    ch.sides[side].recycle_buffer(popped.data);
                }
            }
            if remaining == 0 || !rights.is_empty() {
                break;
            }
        }
        let len = out.len();
        let wake = ch.sides[peer_side].bump_out();
        Ok(UnixReceivedMessage {
            data: out,
            original_len: len,
            rights,
            creds,
            sender_addr: UnixAddress::Unnamed,
            wake: Some(wake),
        })
    }

    /// Zero-allocation receive directly into caller slice `dst` for non-peek
    /// connected sockets (`SOCK_STREAM` / `SOCK_SEQPACKET`). Falls back or handles
    /// `Dgram` separately when needed.
    pub fn try_recv_into(
        &self,
        dst: &mut [u8],
    ) -> Result<UnixRecvIntoOutcome, UnixSocketError> {
        let (channel, side) = {
            let state = self.endpoint.state.lock();
            match &state.role {
                EndpointRole::Connected { channel, side, .. } => (channel.clone(), *side),
                _ => {
                    drop(state);
                    let msg = self.try_recv(dst.len(), false)?;
                    let copy_len = msg.data.len().min(dst.len());
                    dst[..copy_len].copy_from_slice(&msg.data[..copy_len]);
                    return Ok(UnixRecvIntoOutcome {
                        bytes: copy_len,
                        original_len: msg.original_len,
                        rights: msg.rights,
                        wake: msg.wake,
                    });
                }
            }
        };

        let mut ch = channel.state.lock();
        let socket_type = ch.socket_type;
        let peer_side = 1 - side;
        let peer_closed_or_shut = ch.sides[peer_side].closed || ch.sides[peer_side].shut_wr;
        let self_shut_rd = ch.sides[side].shut_rd;

        if ch.sides[side].recv_queue.is_empty() {
            if self_shut_rd || peer_closed_or_shut {
                return Ok(UnixRecvIntoOutcome {
                    bytes: 0,
                    original_len: 0,
                    rights: Vec::new(),
                    wake: None,
                });
            }
            return Err(UnixSocketError::WouldBlock {
                generation: ch.sides[side].generation,
            });
        }

        if socket_type == UnixSocketType::SeqPacket {
            let Some(msg) = ch.sides[side].recv_queue.pop_front() else {
                return Err(UnixSocketError::WouldBlock {
                    generation: ch.sides[side].generation,
                });
            };
            let orig_len = msg.data.len();
            ch.sides[side].queued_bytes = ch.sides[side].queued_bytes.saturating_sub(orig_len);
            let copy_len = orig_len.min(dst.len());
            dst[..copy_len].copy_from_slice(&msg.data[..copy_len]);
            let rights = msg.rights;
            ch.sides[side].recycle_buffer(msg.data);
            let wake = ch.sides[peer_side].bump_out();
            return Ok(UnixRecvIntoOutcome {
                bytes: copy_len,
                original_len: orig_len,
                rights,
                wake: Some(wake),
            });
        }

        // SOCK_STREAM
        let passcred = ch.sides[side].passcred;
        let mut copied = 0_usize;
        let mut rights = Vec::new();
        let mut creds = None;

        while let Some(front) = ch.sides[side].recv_queue.front_mut() {
            if copied > 0 && (!front.rights.is_empty() || (passcred && front.creds != creds)) {
                break;
            }
            if creds.is_none() && passcred {
                creds = front.creds;
            }
            if rights.is_empty() && !front.rights.is_empty() {
                rights = core::mem::take(&mut front.rights);
            }
            let avail = front.remaining();
            let take = avail.min(dst.len() - copied);
            if take > 0 {
                dst[copied..copied + take].copy_from_slice(&front.data[front.offset..front.offset + take]);
                front.offset += take;
                copied += take;
            }
            let empty = front.remaining() == 0;
            ch.sides[side].queued_bytes = ch.sides[side].queued_bytes.saturating_sub(take);
            if empty {
                if let Some(popped) = ch.sides[side].recv_queue.pop_front() {
                    ch.sides[side].recycle_buffer(popped.data);
                }
            }
            if copied >= dst.len() || !rights.is_empty() {
                break;
            }
        }
        let wake = ch.sides[peer_side].bump_out();
        Ok(UnixRecvIntoOutcome {
            bytes: copied,
            original_len: copied,
            rights,
            wake: Some(wake),
        })
    }

    fn try_recv_dgram(
        &self,
        max_len: usize,
        peek: bool,
    ) -> Result<UnixReceivedMessage, UnixSocketError> {
        let mut peek_buf: Vec<u8> = Vec::new();
        let mut state = loop {
            let state = self.endpoint.state.lock();
            if peek {
                if let EndpointRole::Dgram { recv_queue, .. } = &state.role {
                    if let Some(front) = recv_queue.front() {
                        let copy_len = front.data.len().min(max_len);
                        if peek_buf.capacity() < copy_len {
                            drop(state);
                            if peek_buf
                                .try_reserve_exact(copy_len.saturating_sub(peek_buf.len()))
                                .is_err()
                            {
                                return Err(UnixSocketError::NoMemory);
                            }
                            continue;
                        }
                    }
                }
            }
            break state;
        };
        let passcred = state.options.passcred;
        let EndpointRole::Dgram {
            recv_queue,
            queued_bytes,
            shut_rd,
            generation,
            out_generation,
            ..
        } = &mut state.role
        else {
            return Err(UnixSocketError::InvalidArgument);
        };
        if recv_queue.is_empty() {
            if *shut_rd {
                return Ok(UnixReceivedMessage {
                    data: Vec::new(),
                    original_len: 0,
                    rights: Vec::new(),
                    creds: None,
                    sender_addr: UnixAddress::Unnamed,
                    wake: None,
                });
            }
            return Err(UnixSocketError::WouldBlock {
                generation: *generation,
            });
        }
        if peek {
            let Some(front) = recv_queue.front() else {
                return Err(UnixSocketError::WouldBlock {
                    generation: *generation,
                });
            };
            let copy_len = front.data.len().min(max_len);
            peek_buf.clear();
            peek_buf.extend_from_slice(&front.data[..copy_len]);
            let original_len = front.data.len();
            let creds = if passcred { front.creds } else { None };
            let sender_addr = front.sender_addr.clone();
            drop(state);
            return Ok(UnixReceivedMessage {
                data: peek_buf,
                original_len,
                rights: Vec::new(),
                creds,
                sender_addr,
                wake: None,
            });
        }
        let Some(msg) = recv_queue.pop_front() else {
            return Err(UnixSocketError::WouldBlock {
                generation: *generation,
            });
        };
        let orig_len = msg.data.len();
        *queued_bytes = queued_bytes.saturating_sub(orig_len);
        *generation = generation.saturating_add(1);
        *out_generation = out_generation.saturating_add(1);
        let wake = LocalWake {
            token: self.endpoint.description.token(),
            generation: *generation,
        };
        let mut data = msg.data;
        data.truncate(orig_len.min(max_len));
        Ok(UnixReceivedMessage {
            data,
            original_len: orig_len,
            rights: msg.rights,
            creds: if passcred { msg.creds } else { None },
            sender_addr: msg.sender_addr,
            wake: Some(wake),
        })
    }

}

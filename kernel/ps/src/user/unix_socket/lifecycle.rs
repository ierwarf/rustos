//! `AF_UNIX` bind namespace and socket lifecycle transitions.
//!
//! - **Owner:** `kernel-ps` owns the global `AF_UNIX` namespace and socket
//!   creation, bind, listen, accept, connect, shutdown, and final release.
//! - **Boundary:** Connect is all-or-nothing; listener backlog exhaustion returns
//!   `PeerWouldBlock` on the listener token after rolling back the client.
//! - **Lifecycle:** Allocate token and object lease, register in `local_wait`,
//!   transition `Unbound -> Listening | Connected`, and drain unread rights
//!   outside locks on final descriptor release.
//! - **Concurrency:** `UnixSocketNamespace` (class 61) is a strict leaf lock;
//!   never nested with `LocalFdObject`, user copy, or wake dispatch.
//! - **Failure:** Closed/full listeners roll back client state and release the
//!   unpublished server socket with zero leaked namespace entries or charges.
//! - **Forbidden:** Holding `UnixSocketNamespace` across `LocalFdObject` locks,
//!   or dropping `PassedHandle` while holding any spin lock.
//! - **Evidence:** `userspace-wait-set`, `vfs-open-description`.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use kernel_object::api::handle::{HandleRights, SocketHandleRights};
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};

#[cfg(test)]
use super::connect_test_hook;
use super::{
    EndpointRole, UNIX_DEFAULT_BACKLOG, UNIX_DEFAULT_BUF_SIZE, UNIX_MAX_BACKLOG, UnixAddress,
    UnixChannel, UnixChannelSide, UnixNamespaceKey, UnixSocketEndpoint, UnixSocketError,
    UnixSocketHandle, UnixSocketType, dgram_role, new_endpoint, register_endpoint,
};
use crate::user::handles::KernelHandle;
use crate::user::linux as linux_abi;
use crate::user::local_wait::{self, LocalRelease, LocalReleaseEffects, LocalWake};
use crate::user::socket::{PassedHandle, SocketCredentials};

// ---- Global AF_UNIX namespace ---------------------------------------------

struct NamespaceEntry {
    token: u64,
    endpoint: Weak<UnixSocketEndpoint>,
}

struct UnixNamespace {
    entries: BTreeMap<UnixNamespaceKey, NamespaceEntry>,
}

impl UnixNamespace {
    const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }
}

const MAX_UNIX_NAMESPACE_ENTRIES: usize = 1024;

static UNIX_NAMESPACE: TrackedSpinLock<UnixNamespace, { LockClass::UnixSocketNamespace as u8 }> =
    TrackedSpinLock::new(UnixNamespace::new());

fn namespace_insert(
    key: UnixNamespaceKey,
    token: u64,
    endpoint: Weak<UnixSocketEndpoint>,
) -> Result<(), UnixSocketError> {
    let mut reaped_entries: Vec<(UnixNamespaceKey, NamespaceEntry)> = Vec::new();
    let mut dead_keys: Vec<UnixNamespaceKey> = Vec::new();
    let mut entry = Some((key, NamespaceEntry { token, endpoint }));
    let stale_weak = loop {
        let mut ns = UNIX_NAMESPACE.lock();
        let key_ref = &entry.as_ref().expect("entry").0;
        if let Some(existing) = ns.entries.get(key_ref) {
            if existing.endpoint.strong_count() > 0 {
                drop(ns);
                drop(reaped_entries);
                drop(dead_keys);
                drop(entry);
                return Err(UnixSocketError::AddressInUse);
            }
            let (k, v) = entry.take().expect("entry");
            break ns.entries.insert(k, v);
        }
        if ns.entries.len() >= MAX_UNIX_NAMESPACE_ENTRIES {
            let dead_count = ns
                .entries
                .values()
                .filter(|existing| existing.endpoint.strong_count() == 0)
                .count();
            if dead_count == 0 {
                drop(ns);
                drop(reaped_entries);
                drop(dead_keys);
                drop(entry);
                return Err(UnixSocketError::NoMemory);
            }
            if dead_keys.capacity() < dead_count || reaped_entries.capacity() < dead_count {
                drop(ns);
                if dead_keys
                    .try_reserve_exact(dead_count.saturating_sub(dead_keys.len()))
                    .is_err()
                    || reaped_entries
                        .try_reserve_exact(dead_count.saturating_sub(reaped_entries.len()))
                        .is_err()
                {
                    drop(entry);
                    return Err(UnixSocketError::NoMemory);
                }
                continue;
            }
            dead_keys.clear();
            for (existing_key, existing) in ns.entries.iter() {
                if existing.endpoint.strong_count() == 0 && dead_keys.len() < dead_keys.capacity() {
                    dead_keys.push(existing_key.clone());
                }
            }
            for dead in dead_keys.iter() {
                if reaped_entries.len() < reaped_entries.capacity()
                    && let Some(removed) = ns.entries.remove_entry(dead)
                {
                    reaped_entries.push(removed);
                }
            }
            if ns.entries.len() >= MAX_UNIX_NAMESPACE_ENTRIES {
                drop(ns);
                drop(reaped_entries);
                drop(dead_keys);
                drop(entry);
                return Err(UnixSocketError::NoMemory);
            }
        }
        let (k, v) = entry.take().expect("entry");
        break ns.entries.insert(k, v);
    };
    drop(stale_weak);
    drop(reaped_entries);
    drop(dead_keys);
    Ok(())
}

pub(super) fn namespace_remove(key: &UnixNamespaceKey, token: u64) {
    let removed = {
        let mut ns = UNIX_NAMESPACE.lock();
        let matches = ns
            .entries
            .get(key)
            .is_some_and(|entry| entry.token == token);
        if matches {
            ns.entries.remove(key)
        } else {
            None
        }
    };
    drop(removed);
}

pub(super) fn namespace_lookup(key: &UnixNamespaceKey) -> Option<Arc<UnixSocketEndpoint>> {
    let weak = {
        let ns = UNIX_NAMESPACE.lock();
        ns.entries.get(key).map(|entry| entry.endpoint.clone())
    }?;
    weak.upgrade()
}


impl UnixSocketHandle {
    /// Creates an unconnected socket whose memory (one page for the object
    /// plus every byte it queues for a peer) is billed to `charge_group`;
    /// `None` bills nothing. Refusal by the group is `TooManyObjects`.
    pub fn new(
        socket_type: UnixSocketType,
        nonblocking: bool,
        creds: SocketCredentials,
        charge_group: Option<usize>,
    ) -> Result<Self, UnixSocketError> {
        let token = local_wait::allocate_token().ok_or(UnixSocketError::TooManyObjects)?;
        let role = if socket_type == UnixSocketType::Dgram {
            dgram_role(None, None)
        } else {
            EndpointRole::Unbound
        };
        let endpoint = new_endpoint(
            socket_type,
            token,
            nonblocking,
            creds,
            charge_group,
            UnixAddress::Unnamed,
            role,
        )?;
        register_endpoint(&endpoint)?;
        Ok(Self { endpoint })
    }

    /// Creates a connected pair; both ends and their queues are billed to
    /// `charge_group`. Either both exist (and are charged) or neither.
    pub fn new_pair(
        socket_type: UnixSocketType,
        nonblocking: bool,
        creds: SocketCredentials,
        charge_group: Option<usize>,
    ) -> Result<(Self, Self), UnixSocketError> {
        let token0 = local_wait::allocate_token().ok_or(UnixSocketError::TooManyObjects)?;
        let token1 = local_wait::allocate_token().ok_or(UnixSocketError::TooManyObjects)?;

        let (ep0, ep1) = if socket_type == UnixSocketType::Dgram {
            let ep0 = new_endpoint(
                socket_type,
                token0,
                nonblocking,
                creds,
                charge_group,
                UnixAddress::Unnamed,
                dgram_role(None, Some(creds)),
            )?;
            let ep1 = new_endpoint(
                socket_type,
                token1,
                nonblocking,
                creds,
                charge_group,
                UnixAddress::Unnamed,
                dgram_role(Some(Arc::downgrade(&ep0)), Some(creds)),
            )?;
            {
                let mut state0 = ep0.state.lock();
                if let EndpointRole::Dgram { peer, .. } = &mut state0.role {
                    *peer = Some(Arc::downgrade(&ep1));
                }
            }
            (ep0, ep1)
        } else {
            let channel = UnixChannel::new(
                socket_type,
                UnixChannelSide::new(token0, creds, false, UNIX_DEFAULT_BUF_SIZE),
                UnixChannelSide::new(token1, creds, false, UNIX_DEFAULT_BUF_SIZE),
            );
            let connected = |side| EndpointRole::Connected {
                channel: channel.clone(),
                side,
                peer_addr: UnixAddress::Unnamed,
            };
            let ep0 = new_endpoint(
                socket_type,
                token0,
                nonblocking,
                creds,
                charge_group,
                UnixAddress::Unnamed,
                connected(0),
            )?;
            let ep1 = new_endpoint(
                socket_type,
                token1,
                nonblocking,
                creds,
                charge_group,
                UnixAddress::Unnamed,
                connected(1),
            )?;
            (ep0, ep1)
        };
        register_endpoint(&ep0)?;
        if let Err(err) = register_endpoint(&ep1) {
            local_wait::unregister(token0);
            return Err(err);
        }
        Ok((Self { endpoint: ep0 }, Self { endpoint: ep1 }))
    }

    /// Drops one descriptor-table reference. On final release, unregisters from
    /// `local_wait`, removes any namespace bind, notifies any connected peer,
    /// and returns all unread `PassedHandle`s (including unaccepted sockets) to
    /// be released iteratively by the caller with no locks held.
    pub fn release_descriptor_reference(&self) -> (LocalRelease, Vec<PassedHandle>) {
        if !self.endpoint.description.release() {
            return (
                LocalRelease {
                    last: false,
                    wake: None,
                },
                Vec::new(),
            );
        }
        let token = self.token_id();
        local_wait::unregister(token);

        let (bound_key, old_role) = {
            let mut state = self.endpoint.state.lock();
            (
                state.bound_key.take(),
                core::mem::replace(&mut state.role, EndpointRole::Unbound),
            )
        };

        if let Some(key) = bound_key {
            namespace_remove(&key, token);
        }

        let mut drained = Vec::new();
        let mut wake = None;
        match old_role {
            EndpointRole::Unbound => {}
            EndpointRole::Listening {
                accept_queue,
                generation,
                ..
            } => {
                // Connectors blocked on a full backlog re-resolve the (now
                // removed) namespace entry and fail with ECONNREFUSED.
                wake = Some(LocalWake {
                    token,
                    generation: generation.saturating_add(1),
                });
                let rights = HandleRights::Socket(
                    SocketHandleRights::SEND
                        .union(SocketHandleRights::RECV)
                        .union(SocketHandleRights::PASS_FD)
                        .union(SocketHandleRights::TRANSFER),
                );
                for pending in accept_queue {
                    drained.push(PassedHandle::new_with_rights(
                        KernelHandle::UnixSocket(pending),
                        0,
                        rights,
                    ));
                }
            }
            EndpointRole::Connected { channel, side, .. } => {
                let mut ch = channel.state.lock();
                ch.sides[side].closed = true;
                let messages = core::mem::take(&mut ch.sides[side].recv_queue);
                ch.sides[side].queued_bytes = 0;
                wake = Some(ch.sides[1 - side].bump_both());
                drop(ch);
                for mut msg in messages {
                    drained.append(&mut msg.rights);
                }
            }
            EndpointRole::Dgram {
                recv_queue,
                generation,
                ..
            } => {
                wake = Some(LocalWake {
                    token,
                    generation: generation.saturating_add(1),
                });
                for mut msg in recv_queue {
                    drained.append(&mut msg.rights);
                }
            }
        }

        (LocalRelease { last: true, wake }, drained)
    }

    /// Drops one descriptor-table reference and returns unified final-release
    /// effects. Any unread `SCM_RIGHTS` or unaccepted sockets remain in
    /// `LocalReleaseEffects::Final::drained` for iterative caller release.
    pub fn release_descriptor_reference_effects(&self) -> LocalReleaseEffects {
        let (release, drained) = self.release_descriptor_reference();
        LocalReleaseEffects::from_local_release_with_drained(
            release,
            self.epoll_registered(),
            self.token_id(),
            drained,
        )
    }

    pub fn bind(&self, addr: UnixAddress, key: UnixNamespaceKey) -> Result<(), UnixSocketError> {
        {
            let state = self.endpoint.state.lock();
            if state.bound_key.is_some() {
                return Err(UnixSocketError::InvalidArgument);
            }
        }
        let token = self.token_id();
        namespace_insert(key.clone(), token, Arc::downgrade(&self.endpoint))?;
        let mut state = self.endpoint.state.lock();
        if state.bound_key.is_some() {
            drop(state);
            namespace_remove(&key, token);
            return Err(UnixSocketError::InvalidArgument);
        }
        state.bound_addr = addr;
        state.bound_key = Some(key);
        Ok(())
    }

    pub fn listen(&self, backlog: i32) -> Result<(), UnixSocketError> {
        if !self.endpoint.socket_type.is_connection_oriented() {
            return Err(UnixSocketError::OperationNotSupported);
        }
        let capped = if backlog <= 0 {
            UNIX_DEFAULT_BACKLOG
        } else {
            (backlog as usize).min(UNIX_MAX_BACKLOG)
        };
        let mut state = self.endpoint.state.lock();
        if state.bound_key.is_none() {
            return Err(UnixSocketError::InvalidArgument);
        }
        match &mut state.role {
            EndpointRole::Unbound => {
                state.role = EndpointRole::Listening {
                    backlog: capped,
                    accept_queue: VecDeque::new(),
                    generation: 1,
                    in_generation: 1,
                };
                Ok(())
            }
            EndpointRole::Listening { backlog: b, .. } => {
                *b = capped;
                Ok(())
            }
            EndpointRole::Connected { .. } | EndpointRole::Dgram { .. } => {
                Err(UnixSocketError::InvalidArgument)
            }
        }
    }

    pub fn try_accept(
        &self,
        nonblocking: bool,
    ) -> Result<(UnixSocketHandle, UnixAddress, LocalWake), UnixSocketError> {
        if !self.endpoint.socket_type.is_connection_oriented() {
            return Err(UnixSocketError::OperationNotSupported);
        }
        let (accepted, wake) = {
            let mut state = self.endpoint.state.lock();
            let EndpointRole::Listening {
                accept_queue,
                generation,
                ..
            } = &mut state.role
            else {
                return Err(UnixSocketError::InvalidArgument);
            };
            let Some(sock) = accept_queue.pop_front() else {
                return Err(UnixSocketError::WouldBlock {
                    generation: *generation,
                });
            };
            *generation = generation.saturating_add(1);
            // A freed backlog slot wakes connectors blocked on a full queue.
            let wake = LocalWake {
                token: self.endpoint.description.token(),
                generation: *generation,
            };
            (sock, wake)
        };
        accepted.set_nonblocking(nonblocking);
        let peer_addr = accepted.peer_name().unwrap_or(UnixAddress::Unnamed);
        Ok((accepted, peer_addr, wake))
    }

    /// Dissolves a `SOCK_DGRAM` default peer association (`connect(AF_UNSPEC)`).
    pub fn disconnect_dgram(&self) -> Result<(), UnixSocketError> {
        if self.endpoint.socket_type != UnixSocketType::Dgram {
            return Err(UnixSocketError::InvalidArgument);
        }
        let mut state = self.endpoint.state.lock();
        if let EndpointRole::Dgram {
            peer,
            peer_addr,
            peer_creds,
            ..
        } = &mut state.role
        {
            *peer = None;
            *peer_addr = UnixAddress::Unnamed;
            *peer_creds = None;
            Ok(())
        } else {
            Err(UnixSocketError::InvalidArgument)
        }
    }

    pub fn connect(
        &self,
        target_key: &UnixNamespaceKey,
        client_creds: SocketCredentials,
    ) -> Result<Option<LocalWake>, UnixSocketError> {
        let target = namespace_lookup(target_key).ok_or(UnixSocketError::ConnectionRefused)?;
        if target.socket_type != self.endpoint.socket_type {
            return Err(UnixSocketError::ConnectionRefused);
        }

        if self.endpoint.socket_type == UnixSocketType::Dgram {
            let (peer_addr, peer_creds) = {
                let t = target.state.lock();
                (t.bound_addr.clone(), t.creds)
            };
            let mut state = self.endpoint.state.lock();
            if let EndpointRole::Dgram {
                peer,
                peer_addr: pa,
                peer_creds: pc,
                ..
            } = &mut state.role
            {
                *peer = Some(Arc::downgrade(&target));
                *pa = peer_addr;
                *pc = Some(peer_creds);
                return Ok(None);
            }
            return Err(UnixSocketError::InvalidArgument);
        }

        // Connection-oriented (`SOCK_STREAM` / `SOCK_SEQPACKET`):
        let (client_addr, client_passcred, client_rcvbuf) = {
            let state = self.endpoint.state.lock();
            match &state.role {
                EndpointRole::Unbound => (
                    state.bound_addr.clone(),
                    state.options.passcred,
                    state.options.rcvbuf,
                ),
                EndpointRole::Connected { .. } => return Err(UnixSocketError::AlreadyConnected),
                EndpointRole::Listening { .. } | EndpointRole::Dgram { .. } => {
                    return Err(UnixSocketError::InvalidArgument);
                }
            }
        };

        let (server_creds, server_addr, server_passcred, server_rcvbuf) = {
            let t = target.state.lock();
            if !matches!(t.role, EndpointRole::Listening { .. }) {
                return Err(UnixSocketError::ConnectionRefused);
            }
            (
                t.creds,
                t.bound_addr.clone(),
                t.options.passcred,
                t.options.rcvbuf,
            )
        };

        let server_token = local_wait::allocate_token().ok_or(UnixSocketError::TooManyObjects)?;
        let channel = UnixChannel::new(
            self.endpoint.socket_type,
            UnixChannelSide::new(self.token_id(), server_creds, client_passcred, client_rcvbuf),
            UnixChannelSide::new(server_token, client_creds, server_passcred, server_rcvbuf),
        );
        // The accepted socket is allocated in the connecting task's context,
        // so it is billed to the connector's Job (Linux charges the same way).
        let server_ep = new_endpoint(
            self.endpoint.socket_type,
            server_token,
            false,
            server_creds,
            self.endpoint.charge_group,
            server_addr.clone(),
            EndpointRole::Connected {
                channel: channel.clone(),
                side: 1,
                peer_addr: client_addr,
            },
        )?;
        register_endpoint(&server_ep)?;
        let server_handle = UnixSocketHandle {
            endpoint: server_ep,
        };

        #[cfg(test)]
        connect_test_hook::run(self);

        // All-or-nothing: the client moves Unbound -> Connected first (the only
        // step another task can invalidate), then the accept-queue entry is
        // created. A failed enqueue rolls the client back and releases the
        // never-published accepted socket, so no orphan entry or charge
        // outlives a failed connect.
        {
            let mut state = self.endpoint.state.lock();
            if !matches!(state.role, EndpointRole::Unbound) {
                let err = match state.role {
                    EndpointRole::Connected { .. } => UnixSocketError::AlreadyConnected,
                    _ => UnixSocketError::InvalidArgument,
                };
                drop(state);
                let _ = server_handle.release_descriptor_reference();
                return Err(err);
            }
            state.role = EndpointRole::Connected {
                channel: channel.clone(),
                side: 0,
                peer_addr: server_addr,
            };
        }

        let rollback_client = |this: &Self| {
            let mut state = this.endpoint.state.lock();
            if let EndpointRole::Connected { channel: c, .. } = &state.role {
                if Arc::ptr_eq(c, &channel) {
                    state.role = EndpointRole::Unbound;
                }
            }
        };

        let listener_wake = {
            let mut t = target.state.lock();
            match &mut t.role {
                EndpointRole::Listening {
                    backlog,
                    accept_queue,
                    generation,
                    in_generation,
                } => {
                    if accept_queue.len() >= *backlog {
                        let observed = *generation;
                        drop(t);
                        rollback_client(self);
                        let _ = server_handle.release_descriptor_reference();
                        // The connector waits on the *listener's* token: its
                        // accept/close publishes the wake.
                        return Err(UnixSocketError::PeerWouldBlock {
                            token: target.description.token(),
                            generation: observed,
                        });
                    }
                    accept_queue.push_back(server_handle);
                    *generation = generation.saturating_add(1);
                    *in_generation = in_generation.saturating_add(1);
                    LocalWake {
                        token: target.description.token(),
                        generation: *generation,
                    }
                }
                _ => {
                    drop(t);
                    rollback_client(self);
                    let _ = server_handle.release_descriptor_reference();
                    return Err(UnixSocketError::ConnectionRefused);
                }
            }
        };
        {
            let mut state = self.endpoint.state.lock();
            if let EndpointRole::Connected { channel: own, .. } = &state.role
                && Arc::ptr_eq(own, &channel)
            {
                state.connection_committed = true;
            }
        }
        Ok(Some(listener_wake))
    }

    pub fn shutdown(&self, how: u64) -> Result<[Option<LocalWake>; 2], UnixSocketError> {
        let shut_rd = how == linux_abi::SHUT_RD || how == linux_abi::SHUT_RDWR;
        let shut_wr = how == linux_abi::SHUT_WR || how == linux_abi::SHUT_RDWR;
        if !shut_rd && !shut_wr {
            return Err(UnixSocketError::InvalidArgument);
        }

        let connected = {
            let mut state = self.endpoint.state.lock();
            match &mut state.role {
                EndpointRole::Connected { channel, side, .. } => Some((channel.clone(), *side)),
                EndpointRole::Unbound => return Err(UnixSocketError::NotConnected),
                EndpointRole::Listening { .. } => return Ok([None, None]),
                EndpointRole::Dgram {
                    shut_rd: rd,
                    shut_wr: wr,
                    generation,
                    in_generation,
                    out_generation,
                    ..
                } => {
                    if shut_rd {
                        *rd = true;
                        *in_generation = in_generation.saturating_add(1);
                    }
                    if shut_wr {
                        *wr = true;
                        *out_generation = out_generation.saturating_add(1);
                    }
                    *generation = generation.saturating_add(1);
                    return Ok([
                        Some(LocalWake {
                            token: self.endpoint.description.token(),
                            generation: *generation,
                        }),
                        None,
                    ]);
                }
            }
        };

        let Some((channel, side)) = connected else {
            return Err(UnixSocketError::NotConnected);
        };
        let mut ch = channel.state.lock();
        if shut_rd {
            ch.sides[side].shut_rd = true;
        }
        if shut_wr {
            ch.sides[side].shut_wr = true;
        }
        let self_wake = ch.sides[side].bump_both();
        let peer_wake = ch.sides[1 - side].bump_both();
        Ok([Some(self_wake), Some(peer_wake)])
    }

}

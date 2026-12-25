//! D-Bus SASL EXTERNAL authentication, client state, name registry, and routing.
//!
//! - **Owner:** `runtimed` maintains system and per-UID session bus routing state.
//! - **Boundary:** Peer credentials come from kernel `SO_PEERCRED`; SASL/message data is untrusted.
//! - **Lifecycle:** AwaitingNul -> SASL EXTERNAL -> Authenticated -> Hello -> disconnect cleanup.
//! - **Concurrency:** Owned exclusively by the dedicated `runtimed-dbus` poll thread.
//! - **Failure:** Protocol errors, oversized lines, or output overflow disconnect the client.
//! - **Forbidden:** Accepting unverified EXTERNAL UIDs, silent rule drops, or cross-bus routing.
//! - **Evidence:** `runtimed::dbus::tests`.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{ErrorKind, Read};
use std::os::unix::net::UnixStream;
use super::wire::{
    encode_bool, encode_credentials_dict, encode_string, encode_string_array, encode_u32,
    BodyReader, DbusMessage, MatchRule,
};
use super::{
    DEFAULT_BUS_UUID, FLAG_NO_REPLY_EXPECTED, MAX_CLIENT_IN_BYTES, MAX_CLIENT_OUT_BYTES,
    MAX_MATCHES_PER_CLIENT, MAX_NAMES_PER_CLIENT, MAX_READS_PER_TURN, MAX_SASL_LINE_BYTES,
    MSG_ERROR, MSG_METHOD_CALL, MSG_METHOD_RETURN, MSG_SIGNAL,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BusKind {
    System,
    Session(u32),
}

#[derive(Clone, Copy, Debug)]
pub(super) struct PeerCreds {
    pub(super) pid: u32,
    pub(super) uid: u32,
}


#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ClientAuthState {
    AwaitingNul,
    Sasl { pending_external: bool, ok_sent: bool },
    Authenticated,
}

pub(super) struct BusClient {
    pub(super) id: u64,
    pub(super) bus: BusKind,
    pub(super) stream: UnixStream,
    pub(super) creds: PeerCreds,
    pub(super) auth: ClientAuthState,
    pub(super) unique_name: Option<String>,
    pub(super) in_buf: Vec<u8>,
    pub(super) out_buf: VecDeque<u8>,
    pub(super) matches: Vec<MatchRule>,
    /// Set when a message had to be dropped because the peer stopped reading;
    /// the broker disconnects such a client instead of silently losing traffic.
    pub(super) overflowed: bool,
}

impl BusClient {
    pub(super) fn queue_bytes(&mut self, bytes: &[u8]) -> bool {
        if self.out_buf.len().saturating_add(bytes.len()) > MAX_CLIENT_OUT_BYTES {
            self.overflowed = true;
            return false;
        }
        self.out_buf.extend(bytes);
        true
    }

    fn queue_message(&mut self, msg: &DbusMessage) -> bool {
        self.queue_bytes(&msg.encode())
    }
}

pub(super) struct BusState {
    bus_uuid: String,
    next_serial: u32,
    pub(super) next_client_id: u64,
    pub(super) clients: BTreeMap<u64, BusClient>,
    /// `(bus_kind, well_known_name) -> client_id`
    pub(super) names: HashMap<(u32, String), u64>,
}

impl BusState {
    pub(super) fn new() -> Self {
        Self {
            bus_uuid: DEFAULT_BUS_UUID.to_owned(),
            next_serial: 1,
            next_client_id: 1,
            clients: BTreeMap::new(),
            names: HashMap::new(),
        }
    }

    fn alloc_serial(&mut self) -> u32 {
        let s = self.next_serial.max(1);
        self.next_serial = self.next_serial.wrapping_add(1).max(1);
        s
    }

    pub(super) fn bus_scope(bus: BusKind) -> u32 {
        match bus {
            BusKind::System => u32::MAX,
            BusKind::Session(uid) => uid,
        }
    }

    pub(super) fn find_owner(&self, bus: BusKind, name: &str) -> Option<u64> {
        if name.starts_with(':') {
            // Hello derives the name from the client key. Lookup that key,
            // then require the exact published name on the same bus.
            let suffix = name.strip_prefix(":1.")?;
            if suffix.len() > 20 {
                return None;
            }
            let id = suffix.parse::<u64>().ok()?;
            let client = self.clients.get(&id)?;
            return (client.bus == bus && client.unique_name.as_deref() == Some(name))
                .then_some(id);
        }
        self.names.get(&(Self::bus_scope(bus), name.to_owned())).copied()
    }

    pub(super) fn disconnect_client(&mut self, client_id: u64) {
        let Some(client) = self.clients.remove(&client_id) else {
            return;
        };
        let scope = Self::bus_scope(client.bus);
        let owned: Vec<String> = self
            .names
            .iter()
            .filter_map(|((s, name), owner)| (*s == scope && *owner == client_id).then(|| name.clone()))
            .collect();
        for name in &owned {
            self.names.remove(&(scope, name.clone()));
            if let Some(ref unique) = client.unique_name {
                self.broadcast_name_owner_changed(client.bus, name, unique, "");
            }
        }
        if let Some(ref unique) = client.unique_name {
            self.broadcast_name_owner_changed(client.bus, unique, unique, "");
        }
    }

    fn broadcast_name_owner_changed(&mut self, bus: BusKind, name: &str, old: &str, new: &str) {
        let mut body = Vec::new();
        encode_string(&mut body, name);
        encode_string(&mut body, old);
        encode_string(&mut body, new);
        let serial = self.alloc_serial();
        let signal = DbusMessage {
            endian: b'l',
            msg_type: MSG_SIGNAL,
            flags: FLAG_NO_REPLY_EXPECTED,
            serial,
            path: Some(String::from("/org/freedesktop/DBus")),
            interface: Some(String::from("org.freedesktop.DBus")),
            member: Some(String::from("NameOwnerChanged")),
            error_name: None,
            reply_serial: None,
            destination: None,
            sender: Some(String::from("org.freedesktop.DBus")),
            signature: String::from("sss"),
            body,
        };
        let encoded = signal.encode();
        for client in self.clients.values_mut() {
            if client.bus != bus || client.auth != ClientAuthState::Authenticated {
                continue;
            }
            if client
                .matches
                .iter()
                .any(|rule| rule.matches(&signal, &["org.freedesktop.DBus"], Some(name)))
            {
                let _ = client.queue_bytes(&encoded);
            }
        }
    }

    pub(super) fn process_client_read(&mut self, client_id: u64) -> bool {
        let mut chunk = [0_u8; 8192];
        // Bounded per poll turn so one chatty client cannot starve the others;
        // the level-triggered poll re-reports any remaining input.
        for _ in 0..MAX_READS_PER_TURN {
            let res = {
                let Some(client) = self.clients.get_mut(&client_id) else {
                    return false;
                };
                if client.in_buf.len() >= MAX_CLIENT_IN_BYTES {
                    return false;
                }
                let room = chunk.len().min(MAX_CLIENT_IN_BYTES - client.in_buf.len());
                client.stream.read(&mut chunk[..room])
            };
            match res {
                Ok(0) => return false,
                Ok(n) => {
                    if let Some(client) = self.clients.get_mut(&client_id) {
                        client.in_buf.extend_from_slice(&chunk[..n]);
                    }
                    // Consume complete messages after every read so the input
                    // cap only ever bounds one partial message.
                    if !self.advance_sasl(client_id) || !self.advance_messages(client_id) {
                        return false;
                    }
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
        true
    }

    pub(super) fn advance_sasl(&mut self, client_id: u64) -> bool {
        let uuid = &self.bus_uuid;
        loop {
            let Some(client) = self.clients.get_mut(&client_id) else {
                return false;
            };
            match client.auth {
                ClientAuthState::Authenticated => return true,
                ClientAuthState::AwaitingNul => {
                    if client.in_buf.is_empty() {
                        return true;
                    }
                    if client.in_buf[0] != 0 {
                        return false;
                    }
                    client.in_buf.remove(0);
                    client.auth = ClientAuthState::Sasl {
                        pending_external: false,
                        ok_sent: false,
                    };
                }
                ClientAuthState::Sasl {
                    mut pending_external,
                    mut ok_sent,
                } => {
                    let Some(pos) = client.in_buf.windows(2).position(|w| w == b"\r\n") else {
                        if client.in_buf.len() > MAX_SASL_LINE_BYTES {
                            return false;
                        }
                        return true;
                    };
                    if pos > MAX_SASL_LINE_BYTES {
                        return false;
                    }
                    let line_bytes: Vec<u8> = client.in_buf.drain(..pos + 2).collect();
                    let Ok(line) = std::str::from_utf8(&line_bytes[..pos]) else {
                        return false;
                    };
                    if line == "BEGIN" && ok_sent {
                        client.auth = ClientAuthState::Authenticated;
                        return true;
                    } else if line == "NEGOTIATE_UNIX_FD" {
                        if !client.queue_bytes(b"ERROR \"Unix fd passing not supported\"\r\n") {
                            return false;
                        }
                    } else if line == "CANCEL" || line == "AUTH" {
                        pending_external = false;
                        ok_sent = false;
                        if !client.queue_bytes(b"REJECTED EXTERNAL\r\n") {
                            return false;
                        }
                    } else if line == "AUTH EXTERNAL" {
                        pending_external = true;
                        if !client.queue_bytes(b"DATA\r\n") {
                            return false;
                        }
                    } else if let Some(rest) = line.strip_prefix("AUTH EXTERNAL ") {
                        if verify_external_hex(rest.trim(), client.creds.uid) {
                            pending_external = false;
                            ok_sent = true;
                            if !client.queue_bytes(format!("OK {uuid}\r\n").as_bytes()) {
                                return false;
                            }
                        } else if !client.queue_bytes(b"REJECTED EXTERNAL\r\n") {
                            return false;
                        }
                    } else if pending_external && (line == "DATA" || line.starts_with("DATA ")) {
                        let arg = line.strip_prefix("DATA").unwrap_or("").trim();
                        if arg.is_empty() || verify_external_hex(arg, client.creds.uid) {
                            pending_external = false;
                            ok_sent = true;
                            if !client.queue_bytes(format!("OK {uuid}\r\n").as_bytes()) {
                                return false;
                            }
                        } else {
                            pending_external = false;
                            if !client.queue_bytes(b"REJECTED EXTERNAL\r\n") {
                                return false;
                            }
                        }
                    } else if line.starts_with("AUTH ") {
                        if !client.queue_bytes(b"REJECTED EXTERNAL\r\n") {
                            return false;
                        }
                    } else if !client.queue_bytes(b"ERROR \"Unknown command\"\r\n") {
                        return false;
                    }
                    client.auth = ClientAuthState::Sasl {
                        pending_external,
                        ok_sent,
                    };
                }
            }
        }
    }

    pub(super) fn advance_messages(&mut self, client_id: u64) -> bool {
        let mut offset = 0;
        loop {
            let decoded = {
                let Some(client) = self.clients.get_mut(&client_id) else {
                    return false;
                };
                if client.auth != ClientAuthState::Authenticated {
                    return true;
                }
                match DbusMessage::decode(&client.in_buf[offset..]) {
                    Ok(Some((msg, consumed))) => {
                        offset += consumed;
                        Some(msg)
                    }
                    Ok(None) => {
                        // Dispatch in wire order, then move the incomplete
                        // suffix only once. Draining each complete frame made
                        // a batch of small messages move its tail repeatedly.
                        client.in_buf.drain(..offset);
                        None
                    }
                    Err(_) => return false,
                }
            };
            let Some(msg) = decoded else {
                return true;
            };
            if !self.dispatch_message(client_id, msg) {
                return false;
            }
        }
    }

    fn dispatch_message(&mut self, sender_id: u64, mut msg: DbusMessage) -> bool {
        let Some((bus, sender_unique, sender_creds)) = self.clients.get(&sender_id).map(|c| {
            (c.bus, c.unique_name.clone(), c.creds)
        }) else {
            return false;
        };

        if sender_unique.is_none() {
            let is_hello = msg.msg_type == MSG_METHOD_CALL
                && msg.destination.as_deref() == Some("org.freedesktop.DBus")
                && msg.member.as_deref() == Some("Hello");
            if !is_hello {
                return false;
            }
            let unique = format!(":1.{sender_id}");
            if let Some(c) = self.clients.get_mut(&sender_id) {
                c.unique_name = Some(unique.clone());
            }
            let mut reply_body = Vec::new();
            encode_string(&mut reply_body, &unique);
            let reply_serial = self.alloc_serial();
            let reply = DbusMessage {
                endian: b'l',
                msg_type: MSG_METHOD_RETURN,
                flags: FLAG_NO_REPLY_EXPECTED,
                serial: reply_serial,
                path: None,
                interface: None,
                member: None,
                error_name: None,
                reply_serial: Some(msg.serial),
                destination: Some(unique.clone()),
                sender: Some(String::from("org.freedesktop.DBus")),
                signature: String::from("s"),
                body: reply_body.clone(),
            };
            let acq_serial = self.alloc_serial();
            let acquired = DbusMessage {
                endian: b'l',
                msg_type: MSG_SIGNAL,
                flags: FLAG_NO_REPLY_EXPECTED,
                serial: acq_serial,
                path: Some(String::from("/org/freedesktop/DBus")),
                interface: Some(String::from("org.freedesktop.DBus")),
                member: Some(String::from("NameAcquired")),
                error_name: None,
                reply_serial: None,
                destination: Some(unique.clone()),
                sender: Some(String::from("org.freedesktop.DBus")),
                signature: String::from("s"),
                body: reply_body,
            };
            let ok = if let Some(c) = self.clients.get_mut(&sender_id) {
                c.queue_message(&reply) && c.queue_message(&acquired)
            } else {
                false
            };
            if ok {
                self.broadcast_name_owner_changed(bus, &unique, "", &unique);
            }
            return ok;
        }

        let unique = sender_unique.unwrap_or_default();
        if msg.destination.as_deref() == Some("org.freedesktop.DBus") {
            return self.handle_driver_call(sender_id, bus, &unique, sender_creds, &msg);
        }

        msg.sender = Some(unique.clone());
        let encoded = msg.encode();
        if let Some(ref dest) = msg.destination {
            if let Some(target_id) = self.find_owner(bus, dest) {
                if let Some(target) = self.clients.get_mut(&target_id) {
                    let _ = target.queue_bytes(&encoded);
                }
            } else if msg.msg_type == MSG_METHOD_CALL && (msg.flags & FLAG_NO_REPLY_EXPECTED) == 0 {
                self.send_error(
                    sender_id,
                    &unique,
                    msg.serial,
                    "org.freedesktop.DBus.Error.ServiceUnknown",
                    &format!("The name {dest} was not provided by any .service files"),
                );
            }
            return true;
        }

        let scope = Self::bus_scope(bus);
        let mut sender_refs = vec![unique.as_str()];
        for ((s, name), owner) in &self.names {
            if *s == scope && *owner == sender_id {
                sender_refs.push(name.as_str());
            }
        }
        let arg0 = if msg.signature.starts_with('s') {
            BodyReader::new(msg.endian, &msg.body).read_str_ref().ok()
        } else {
            None
        };
        for client in self.clients.values_mut() {
            if client.bus != bus || client.auth != ClientAuthState::Authenticated {
                continue;
            }
            if client
                .matches
                .iter()
                .any(|rule| rule.matches(&msg, &sender_refs, arg0))
            {
                let _ = client.queue_bytes(&encoded);
            }
        }
        true
    }

    pub(super) fn handle_driver_call(
        &mut self,
        sender_id: u64,
        bus: BusKind,
        unique: &str,
        creds: PeerCreds,
        msg: &DbusMessage,
    ) -> bool {
        if msg.msg_type != MSG_METHOD_CALL {
            return true;
        }
        let no_reply = (msg.flags & FLAG_NO_REPLY_EXPECTED) != 0;
        let member = msg.member.as_deref().unwrap_or("");
        let mut reader = BodyReader::new(msg.endian, &msg.body);
        match member {
            "Hello" => {
                if !no_reply {
                    let mut body = Vec::new();
                    encode_string(&mut body, unique);
                    self.send_reply(sender_id, unique, msg.serial, "s", body);
                }
            }
            "RequestName" => {
                let Ok(name) = reader.read_str() else {
                    if !no_reply {
                        self.send_error(sender_id, unique, msg.serial, "org.freedesktop.DBus.Error.InvalidArgs", "bad args");
                    }
                    return true;
                };
                let _flags = reader.read_u32().unwrap_or(0);
                if name.is_empty() || name.starts_with(':') || name == "org.freedesktop.DBus" {
                    if !no_reply {
                        self.send_error(sender_id, unique, msg.serial, "org.freedesktop.DBus.Error.InvalidArgs", "invalid name");
                    }
                    return true;
                }
                let scope = Self::bus_scope(bus);
                let reply_code = match self.names.get(&(scope, name.clone())).copied() {
                    None => {
                        // Every name is a heap key held for the connection's
                        // life; an unbounded count is client-driven growth.
                        let owned = self
                            .names
                            .iter()
                            .filter(|((s, _), owner)| *s == scope && **owner == sender_id)
                            .count();
                        if owned >= MAX_NAMES_PER_CLIENT {
                            if !no_reply {
                                self.send_error(
                                    sender_id,
                                    unique,
                                    msg.serial,
                                    "org.freedesktop.DBus.Error.LimitsExceeded",
                                    "too many names owned by this connection",
                                );
                            }
                            return true;
                        }
                        self.names.insert((scope, name.clone()), sender_id);
                        let mut sig_body = Vec::new();
                        encode_string(&mut sig_body, &name);
                        self.send_signal(sender_id, unique, "NameAcquired", "s", sig_body);
                        self.broadcast_name_owner_changed(bus, &name, "", unique);
                        1 // PRIMARY_OWNER
                    }
                    Some(owner) if owner == sender_id => 4, // ALREADY_OWNER
                    Some(_) => 3, // EXISTS
                };
                if !no_reply {
                    let mut body = Vec::new();
                    encode_u32(&mut body, reply_code);
                    self.send_reply(sender_id, unique, msg.serial, "u", body);
                }
            }
            "ReleaseName" => {
                let Ok(name) = reader.read_str() else {
                    if !no_reply {
                        self.send_error(sender_id, unique, msg.serial, "org.freedesktop.DBus.Error.InvalidArgs", "bad args");
                    }
                    return true;
                };
                let scope = Self::bus_scope(bus);
                let code = match self.names.get(&(scope, name.clone())).copied() {
                    None => 2, // NON_EXISTENT
                    Some(owner) if owner == sender_id => {
                        self.names.remove(&(scope, name.clone()));
                        let mut sig_body = Vec::new();
                        encode_string(&mut sig_body, &name);
                        self.send_signal(sender_id, unique, "NameLost", "s", sig_body);
                        self.broadcast_name_owner_changed(bus, &name, unique, "");
                        1 // RELEASED
                    }
                    Some(_) => 3, // NOT_OWNER
                };
                if !no_reply {
                    let mut body = Vec::new();
                    encode_u32(&mut body, code);
                    self.send_reply(sender_id, unique, msg.serial, "u", body);
                }
            }
            "NameHasOwner" => {
                let Ok(name) = reader.read_str() else {
                    if !no_reply {
                        self.send_error(sender_id, unique, msg.serial, "org.freedesktop.DBus.Error.InvalidArgs", "bad args");
                    }
                    return true;
                };
                let has = name == "org.freedesktop.DBus" || self.find_owner(bus, &name).is_some();
                if !no_reply {
                    let mut body = Vec::new();
                    encode_bool(&mut body, has);
                    self.send_reply(sender_id, unique, msg.serial, "b", body);
                }
            }
            "GetNameOwner" => {
                let Ok(name) = reader.read_str() else {
                    if !no_reply {
                        self.send_error(sender_id, unique, msg.serial, "org.freedesktop.DBus.Error.InvalidArgs", "bad args");
                    }
                    return true;
                };
                if name == "org.freedesktop.DBus" {
                    if !no_reply {
                        let mut body = Vec::new();
                        encode_string(&mut body, "org.freedesktop.DBus");
                        self.send_reply(sender_id, unique, msg.serial, "s", body);
                    }
                } else if let Some(owner) = self
                    .find_owner(bus, &name)
                    .and_then(|id| self.clients.get(&id))
                    .and_then(|c| c.unique_name.clone())
                {
                    if !no_reply {
                        let mut body = Vec::new();
                        encode_string(&mut body, &owner);
                        self.send_reply(sender_id, unique, msg.serial, "s", body);
                    }
                } else if !no_reply {
                    self.send_error(
                        sender_id,
                        unique,
                        msg.serial,
                        "org.freedesktop.DBus.Error.NameHasNoOwner",
                        &format!("Could not get owner of name '{name}': no such name"),
                    );
                }
            }
            "ListNames" => {
                if !no_reply {
                    let scope = Self::bus_scope(bus);
                    let mut names = vec![String::from("org.freedesktop.DBus")];
                    for client in self.clients.values() {
                        if client.bus == bus {
                            if let Some(ref u) = client.unique_name {
                                names.push(u.clone());
                            }
                        }
                    }
                    for (s, name) in self.names.keys() {
                        if *s == scope {
                            names.push(name.clone());
                        }
                    }
                    let mut body = Vec::new();
                    encode_string_array(&mut body, &names);
                    self.send_reply(sender_id, unique, msg.serial, "as", body);
                }
            }
            "ListActivatableNames" => {
                if !no_reply {
                    let mut body = Vec::new();
                    encode_string_array(&mut body, &[]);
                    self.send_reply(sender_id, unique, msg.serial, "as", body);
                }
            }
            "GetConnectionUnixUser" => {
                let Ok(name) = reader.read_str() else {
                    if !no_reply {
                        self.send_error(sender_id, unique, msg.serial, "org.freedesktop.DBus.Error.InvalidArgs", "bad args");
                    }
                    return true;
                };
                let uid = if name == "org.freedesktop.DBus" {
                    Some(0)
                } else {
                    self.find_owner(bus, &name)
                        .and_then(|id| self.clients.get(&id))
                        .map(|c| c.creds.uid)
                };
                if !no_reply {
                    match uid {
                        Some(uid) => {
                            let mut body = Vec::new();
                            encode_u32(&mut body, uid);
                            self.send_reply(sender_id, unique, msg.serial, "u", body);
                        }
                        None => self.send_error(
                            sender_id,
                            unique,
                            msg.serial,
                            "org.freedesktop.DBus.Error.NameHasNoOwner",
                            "no such name",
                        ),
                    }
                }
            }
            "GetConnectionUnixProcessID" => {
                let Ok(name) = reader.read_str() else {
                    if !no_reply {
                        self.send_error(sender_id, unique, msg.serial, "org.freedesktop.DBus.Error.InvalidArgs", "bad args");
                    }
                    return true;
                };
                let pid = if name == "org.freedesktop.DBus" {
                    Some(std::process::id())
                } else {
                    self.find_owner(bus, &name)
                        .and_then(|id| self.clients.get(&id))
                        .map(|c| c.creds.pid)
                };
                if !no_reply {
                    match pid {
                        Some(pid) => {
                            let mut body = Vec::new();
                            encode_u32(&mut body, pid);
                            self.send_reply(sender_id, unique, msg.serial, "u", body);
                        }
                        None => self.send_error(
                            sender_id,
                            unique,
                            msg.serial,
                            "org.freedesktop.DBus.Error.NameHasNoOwner",
                            "no such name",
                        ),
                    }
                }
            }
            "GetConnectionCredentials" => {
                let Ok(name) = reader.read_str() else {
                    if !no_reply {
                        self.send_error(sender_id, unique, msg.serial, "org.freedesktop.DBus.Error.InvalidArgs", "bad args");
                    }
                    return true;
                };
                let target = if name == "org.freedesktop.DBus" {
                    Some(PeerCreds {
                        pid: std::process::id(),
                        uid: 0,
                    })
                } else {
                    self.find_owner(bus, &name)
                        .and_then(|id| self.clients.get(&id))
                        .map(|c| c.creds)
                };
                if !no_reply {
                    match target {
                        Some(c) => {
                            let mut body = Vec::new();
                            encode_credentials_dict(&mut body, c.uid, c.pid);
                            self.send_reply(sender_id, unique, msg.serial, "a{sv}", body);
                        }
                        None => self.send_error(
                            sender_id,
                            unique,
                            msg.serial,
                            "org.freedesktop.DBus.Error.NameHasNoOwner",
                            "no such name",
                        ),
                    }
                }
            }
            "GetId" => {
                if !no_reply {
                    let mut body = Vec::new();
                    encode_string(&mut body, &self.bus_uuid);
                    self.send_reply(sender_id, unique, msg.serial, "s", body);
                }
            }
            "AddMatch" => {
                let Ok(spec) = reader.read_str() else {
                    if !no_reply {
                        self.send_error(sender_id, unique, msg.serial, "org.freedesktop.DBus.Error.InvalidArgs", "bad args");
                    }
                    return true;
                };
                let rule = MatchRule::parse(&spec);
                let mut accepted = false;
                if let Some(c) = self.clients.get_mut(&sender_id) {
                    if c.matches.len() < MAX_MATCHES_PER_CLIENT {
                        c.matches.push(rule);
                        accepted = true;
                    }
                }
                if !no_reply {
                    // A rule that was dropped must not be acknowledged: the
                    // client would wait forever for signals it never subscribed to.
                    if accepted {
                        self.send_reply(sender_id, unique, msg.serial, "", Vec::new());
                    } else {
                        self.send_error(
                            sender_id,
                            unique,
                            msg.serial,
                            "org.freedesktop.DBus.Error.LimitsExceeded",
                            "too many match rules on this connection",
                        );
                    }
                }
            }
            "RemoveMatch" => {
                let Ok(spec) = reader.read_str() else {
                    if !no_reply {
                        self.send_error(sender_id, unique, msg.serial, "org.freedesktop.DBus.Error.InvalidArgs", "bad args");
                    }
                    return true;
                };
                let rule = MatchRule::parse(&spec);
                let removed = if let Some(c) = self.clients.get_mut(&sender_id) {
                    if let Some(idx) = c.matches.iter().position(|r| *r == rule) {
                        c.matches.remove(idx);
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if !no_reply {
                    if removed {
                        self.send_reply(sender_id, unique, msg.serial, "", Vec::new());
                    } else {
                        self.send_error(
                            sender_id,
                            unique,
                            msg.serial,
                            "org.freedesktop.DBus.Error.MatchRuleNotFound",
                            "match rule not found",
                        );
                    }
                }
            }
            "StartServiceByName" => {
                if !no_reply {
                    let name = reader.read_str().unwrap_or_default();
                    self.send_error(
                        sender_id,
                        unique,
                        msg.serial,
                        "org.freedesktop.DBus.Error.ServiceUnknown",
                        &format!("The name {name} was not provided by any .service files"),
                    );
                }
            }
            "UpdateActivationEnvironment" => {
                if !no_reply {
                    let _ = creds;
                    self.send_reply(sender_id, unique, msg.serial, "", Vec::new());
                }
            }
            _ => {
                if !no_reply {
                    self.send_error(
                        sender_id,
                        unique,
                        msg.serial,
                        "org.freedesktop.DBus.Error.UnknownMethod",
                        &format!("Method \"{member}\" is not implemented"),
                    );
                }
            }
        }
        true
    }

    fn send_reply(
        &mut self,
        target_id: u64,
        destination: &str,
        reply_serial: u32,
        signature: &str,
        body: Vec<u8>,
    ) {
        let serial = self.alloc_serial();
        let reply = DbusMessage {
            endian: b'l',
            msg_type: MSG_METHOD_RETURN,
            flags: FLAG_NO_REPLY_EXPECTED,
            serial,
            path: None,
            interface: None,
            member: None,
            error_name: None,
            reply_serial: Some(reply_serial),
            destination: Some(destination.to_owned()),
            sender: Some(String::from("org.freedesktop.DBus")),
            signature: signature.to_owned(),
            body,
        };
        if let Some(c) = self.clients.get_mut(&target_id) {
            let _ = c.queue_message(&reply);
        }
    }

    fn send_signal(
        &mut self,
        target_id: u64,
        destination: &str,
        member: &str,
        signature: &str,
        body: Vec<u8>,
    ) {
        let serial = self.alloc_serial();
        let sig = DbusMessage {
            endian: b'l',
            msg_type: MSG_SIGNAL,
            flags: FLAG_NO_REPLY_EXPECTED,
            serial,
            path: Some(String::from("/org/freedesktop/DBus")),
            interface: Some(String::from("org.freedesktop.DBus")),
            member: Some(member.to_owned()),
            error_name: None,
            reply_serial: None,
            destination: Some(destination.to_owned()),
            sender: Some(String::from("org.freedesktop.DBus")),
            signature: signature.to_owned(),
            body,
        };
        if let Some(c) = self.clients.get_mut(&target_id) {
            let _ = c.queue_message(&sig);
        }
    }

    fn send_error(
        &mut self,
        target_id: u64,
        destination: &str,
        reply_serial: u32,
        error_name: &str,
        message: &str,
    ) {
        let serial = self.alloc_serial();
        let mut body = Vec::new();
        encode_string(&mut body, message);
        let err = DbusMessage {
            endian: b'l',
            msg_type: MSG_ERROR,
            flags: FLAG_NO_REPLY_EXPECTED,
            serial,
            path: None,
            interface: None,
            member: None,
            error_name: Some(error_name.to_owned()),
            reply_serial: Some(reply_serial),
            destination: Some(destination.to_owned()),
            sender: Some(String::from("org.freedesktop.DBus")),
            signature: String::from("s"),
            body,
        };
        if let Some(c) = self.clients.get_mut(&target_id) {
            let _ = c.queue_message(&err);
        }
    }
}

fn verify_external_hex(hex_str: &str, expected_uid: u32) -> bool {
    if hex_str.is_empty() || hex_str.len() % 2 != 0 {
        return false;
    }
    let mut bytes = Vec::with_capacity(hex_str.len() / 2);
    let raw = hex_str.as_bytes();
    for pair in raw.chunks_exact(2) {
        let Ok(s) = std::str::from_utf8(pair) else {
            return false;
        };
        let Ok(byte) = u8::from_str_radix(s, 16) else {
            return false;
        };
        bytes.push(byte);
    }
    let Ok(uid_text) = std::str::from_utf8(&bytes) else {
        return false;
    };
    uid_text.parse::<u32>() == Ok(expected_uid)
}


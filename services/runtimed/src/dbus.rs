//! Minimal Ring3 D-Bus message bus broker (system + per-session buses).
//!
//! - **Owner:** `runtimed` hosts the Ring3 D-Bus listeners on `/run/dbus/system_bus_socket`
//!   and `{runtime_dir}/bus` so Linux toolkits (`libdbus-1`, Chromium, QtDBus) connect
//!   over genuine `AF_UNIX` `SOCK_STREAM` sockets with kernel `SO_PEERCRED` auth.
//! - **Protocol:** D-Bus SASL `EXTERNAL` authentication + D-Bus binary wire v1
//!   (`org.freedesktop.DBus` bus management + peer-to-peer routing + signal matching).
//! - **Concurrency:** Runs on a dedicated `runtimed-dbus` background thread driven by
//!   nonblocking I/O and `libc::poll`; never blocks the main `runtimed` broker loop.


mod broker;
mod server;
#[cfg(test)]
mod tests;
mod wire;

pub(crate) use server::{ensure_session_bus, start};
#[cfg(test)]
use broker::{BusClient, BusKind, BusState, ClientAuthState, PeerCreds};
#[cfg(test)]
use server::{bind_unix_socket, peer_allowed, run_broker_loop, BrokerRegistry, ListenerEntry};
#[cfg(test)]
use std::collections::VecDeque;
#[cfg(test)]
use std::io::{Read, Write};
#[cfg(test)]
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
#[cfg(test)]
use std::os::unix::net::UnixStream;
#[cfg(test)]
use std::path::Path;
#[cfg(test)]
use std::sync::Mutex;
#[cfg(test)]
use wire::{
    encode_string, encode_u32, read_dbus_str, read_dbus_string, write_u32,
    BodyReader, DbusMessage,
};

pub(crate) const SYSTEM_BUS_SOCKET_PATH: &str = "/run/dbus/system_bus_socket";
const DEFAULT_BUS_UUID: &str = "727573746f7364627573303030303031";
const MAX_SASL_LINE_BYTES: usize = 512;
const MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
const MAX_CLIENT_IN_BYTES: usize = 4 * 1024 * 1024 + 4096;
const MAX_CLIENT_OUT_BYTES: usize = 8 * 1024 * 1024;
const MAX_BUS_CLIENTS: usize = 128;
const MAX_MATCHES_PER_CLIENT: usize = 256;
const MAX_NAMES_PER_CLIENT: usize = 256;
const MAX_READS_PER_TURN: usize = 64;

const MSG_METHOD_CALL: u8 = 1;
const MSG_METHOD_RETURN: u8 = 2;
const MSG_ERROR: u8 = 3;
const MSG_SIGNAL: u8 = 4;

const FLAG_NO_REPLY_EXPECTED: u8 = 0x1;

const FIELD_PATH: u8 = 1;
const FIELD_INTERFACE: u8 = 2;
const FIELD_MEMBER: u8 = 3;
const FIELD_ERROR_NAME: u8 = 4;
const FIELD_REPLY_SERIAL: u8 = 5;
const FIELD_DESTINATION: u8 = 6;
const FIELD_SENDER: u8 = 7;
const FIELD_SIGNATURE: u8 = 8;

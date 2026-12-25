//! Host vsock control listener, rate limiting, and authenticated input-relay loop.
//!
//! - **Owner:** `rustos-driver-domain-host` owns accepting DVM control connections, authenticating peers, and rate-limiting relayed input.
//! - **Boundary:** Peer vsock streams and incoming event bursts are untrusted and bounded by setup timeout and per-second rate caps.
//! - **Lifecycle:** Binds private vsock endpoint, authenticates one peer per connection, relays bounded input, and emits cleanup frames on teardown.
//! - **Concurrency:** Owns listener fd and connection stream; delegates shared-ring publication to `InputRingSink`.
//! - **Failure:** Auth failure, rate abuse, or relay errors trigger cleanup frames and return explicit error context.
//! - **Forbidden:** No unauthenticated event forwarding and no dropping cleanup frames.
//! - **Evidence:** `libs/driver-domain-host/src/tests.rs`.

use super::*;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InputRelayResult {
    pub probe: ProbeResult,
    pub forwarded_events: u64,
}

/// L0-side admission guard. It rejects an abusive DVM stream before it can
/// consume the fixed ring's cleanup reserve or starve inputd's bounded broker.
pub(super) struct InputRelayRate {
    window_started: Instant,
    last_frame_at: Option<Instant>,
    max_inter_frame_gap: Duration,
    total_frames: u32,
    key_frames: u32,
}

impl InputRelayRate {
    pub(super) fn new() -> Self {
        Self {
            window_started: Instant::now(),
            last_frame_at: None,
            max_inter_frame_gap: Duration::ZERO,
            total_frames: 0,
            key_frames: 0,
        }
    }

    pub(super) fn admit(&mut self, event: LinuxEvdevInputEvent) -> Result<()> {
        let now = Instant::now();
        if let Some(previous) = self.last_frame_at {
            self.max_inter_frame_gap = self
                .max_inter_frame_gap
                .max(now.saturating_duration_since(previous));
        }
        self.last_frame_at = Some(now);
        if now.saturating_duration_since(self.window_started) >= Duration::from_secs(1) {
            if std::env::var_os("RUSTOS_DVM_INPUT_PROFILE").as_deref()
                == Some(std::ffi::OsStr::new("1"))
            {
                eprintln!(
                    "rustos-dvm-input-relay: frames={} max_gap_us={}",
                    self.total_frames,
                    self.max_inter_frame_gap.as_micros()
                );
            }
            self.window_started = now;
            self.max_inter_frame_gap = Duration::ZERO;
            self.total_frames = 0;
            self.key_frames = 0;
        }
        if self.total_frames >= INPUT_RELAY_MAX_FRAMES_PER_SECOND {
            bail!("Linux DVM input stream exceeds L0 frame rate budget");
        }
        if matches!(event, LinuxEvdevInputEvent::Key(_))
            && self.key_frames >= INPUT_RELAY_MAX_KEYS_PER_SECOND
        {
            bail!("Linux DVM input stream exceeds L0 keyboard rate budget");
        }
        self.total_frames += 1;
        if matches!(event, LinuxEvdevInputEvent::Key(_)) {
            self.key_frames += 1;
        }
        Ok(())
    }
}

/// A listener bound by L0 before a DVM is started.
///
/// An accepted source CID is necessary but not sufficient identity: the hello
/// frame must also match the launch-bound DVM contract.
#[derive(Debug)]
pub struct HostControlListener {
    fd: OwnedFd,
    expected_dvm_cid: u32,
    contract: ControlContract,
    control_secret: ControlSecret,
}

impl HostControlListener {
    pub fn bind(
        expected_dvm_cid: u32,
        contract: ControlContract,
        control_secret: ControlSecret,
    ) -> Result<Self> {
        if expected_dvm_cid <= 2 {
            bail!("invalid DVM vsock identity cid={expected_dvm_cid}");
        }
        // Keep endpoint selection at the secret-owning L0 boundary. Exposing a
        // caller-selected public port here would let a future caller silently
        // undo the same-CID setup-slot isolation.
        let port = control_secret.control_port();
        // SAFETY: `socket` takes only integer arguments; the returned descriptor is checked
        // for failure right below.
        let fd = unsafe { libc::socket(AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error()).context("create host AF_VSOCK listener");
        }
        // SAFETY: `fd` was just returned by `socket`, checked non-negative, and has no
        // other owner, so `OwnedFd` takes unique ownership and closes it exactly once.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let address = SockaddrVm::new(VMADDR_CID_ANY, port);
        // SAFETY: `address` is a live `repr(C)` SockaddrVm (no padding, all bytes
        // initialized) and the length passed is its exact size; `fd` is a valid socket.
        let bind_result = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&raw const address).cast::<libc::sockaddr>(),
                size_of::<SockaddrVm>() as libc::socklen_t,
            )
        };
        if bind_result != 0 {
            return Err(std::io::Error::last_os_error()).context("bind host AF_VSOCK listener");
        }
        // SAFETY: `listen` takes only the live socket descriptor `fd` and an integer backlog.
        if unsafe { libc::listen(fd.as_raw_fd(), 4) } != 0 {
            return Err(std::io::Error::last_os_error()).context("listen on host AF_VSOCK");
        }
        Ok(Self {
            fd,
            expected_dvm_cid,
            contract,
            control_secret,
        })
    }

    pub fn probe_once(&self, timeout: Duration) -> Result<ProbeResult> {
        let deadline = Some(Instant::now().checked_add(timeout).ok_or_else(|| anyhow!("probe deadline overflow"))?);
        let mut connection = self.accept_authenticated(deadline)?;
        Self::probe_connection(self.expected_dvm_cid, &mut connection, deadline)
    }

    /// Relay Linux evdev keyboard and pointer events from one authenticated
    /// DVM into a host-owned RustOS virtual input endpoint.
    ///
    /// The DVM chooses neither the destination nor the wire format.  L0 sends
    /// a fresh session frame, validates every event before assigning its own
    /// monotonic sequence number, and fails closed on malformed stream data.
    pub fn relay_input_once(
        &self,
        timeout: Duration,
        sink: &mut impl RustosInputSink,
    ) -> Result<InputRelayResult> {
        self.relay_input_once_inner(Some(timeout), timeout, sink, |_| Ok(()))
    }

    /// Like [`Self::relay_input_once`], but reports the verified DVM endpoint
    /// after the RustOS relay session is installed and before waiting for the
    /// first human input event.  KVM smoke uses this to prove endpoint setup
    /// without reintroducing synthetic QMP input.
    pub fn relay_input_once_with_ready(
        &self,
        setup_timeout: Duration,
        receiver_timeout: Duration,
        sink: &mut impl RustosInputSink,
        on_ready: impl FnOnce(&ProbeResult) -> Result<()>,
    ) -> Result<InputRelayResult> {
        self.relay_input_once_inner(Some(setup_timeout), receiver_timeout, sink, on_ready)
    }

    /// Relay one DVM input session with a bounded authentication/setup stage
    /// and no deadline for a healthy, idle input stream. This is for a
    /// developer-owned interactive VM session; smoke tests must use the
    /// caller-selected bounded methods above. A same-CID peer that never sends
    /// a HELLO or proof therefore cannot hold the listener forever. A
    /// disconnect still emits input cleanup and returns an error to the
    /// session supervisor for reconnect handling.
    pub fn relay_input_once_unbounded(
        &self,
        sink: &mut impl RustosInputSink,
    ) -> Result<InputRelayResult> {
        self.relay_input_once_inner(
            Some(Duration::from_secs(5)),
            Duration::from_secs(30),
            sink,
            |_| Ok(()),
        )
    }

    fn relay_input_once_inner(
        &self,
        setup_timeout: Option<Duration>,
        receiver_timeout: Duration,
        sink: &mut impl RustosInputSink,
        on_ready: impl FnOnce(&ProbeResult) -> Result<()>,
    ) -> Result<InputRelayResult> {
        let deadline = setup_timeout
            .map(|timeout| {
                Instant::now()
                    .checked_add(timeout)
                    .ok_or_else(|| anyhow!("input relay setup deadline overflow"))
            })
            .transpose()?;
        let mut connection = self.accept_authenticated(deadline)?;
        relay_authenticated_connection(
            self.expected_dvm_cid,
            &mut connection,
            deadline,
            receiver_timeout,
            sink,
            on_ready,
        )
    }

    fn accept_authenticated(&self, deadline: Option<Instant>) -> Result<std::fs::File> {
        let connection = loop {
            let remaining = remaining_setup(deadline)?;
            let timeout_ms = remaining
                .map(|duration| {
                    // Round up so a sub-millisecond remainder still waits.
                    duration.as_micros().div_ceil(1000).min(i32::MAX as u128) as libc::c_int
                })
                .unwrap_or(-1);
            let mut pollfd = libc::pollfd {
                fd: self.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `pollfd` is a live local for the duration of the call and the count of 1
            // matches the single entry passed.
            let ready = unsafe { libc::poll(&mut pollfd, 1, timeout_ms) };
            if ready == 0 {
                bail!("timed out waiting for Linux DVM vsock control connection");
            }
            if ready < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error).context("poll host AF_VSOCK listener");
            }
            let mut peer = SockaddrVm::new(0, 0);
            let mut peer_len = size_of::<SockaddrVm>() as libc::socklen_t;
            // SAFETY: `peer` and `peer_len` are live locals, `peer_len` holds the exact size of
            // `peer`, so the kernel writes at most size_of::<SockaddrVm>() bytes into it;
            // the listener descriptor is owned by `self` and open.
            let accepted = unsafe {
                libc::accept4(
                    self.fd.as_raw_fd(),
                    (&raw mut peer).cast::<libc::sockaddr>(),
                    &raw mut peer_len,
                    libc::SOCK_CLOEXEC,
                )
            };
            if accepted < 0 {
                let error = std::io::Error::last_os_error();
                match error.kind() {
                    // A peer that reset before accept, or a signal, must not
                    // abort the wait for the expected DVM.
                    std::io::ErrorKind::Interrupted
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::WouldBlock => continue,
                    _ => return Err(error).context("accept Linux DVM vsock connection"),
                }
            }
            // SAFETY: `accepted` was returned by `accept4` and checked non-negative above, so
            // it is a fresh descriptor owned by nobody else; `File` closes it exactly once.
            let connection = unsafe { std::fs::File::from_raw_fd(accepted) };
            if peer.family != AF_VSOCK as libc::sa_family_t || peer.cid != self.expected_dvm_cid {
                // Any local guest can connect to the listening port; a wrong
                // peer is dropped without ending the wait for the real DVM.
                eprintln!(
                    "rejected DVM vsock peer cid={} expected={}",
                    peer.cid, self.expected_dvm_cid
                );
                drop(connection);
                continue;
            }
            break connection;
        };
        authenticate_control_connection(&connection, &self.contract, &self.control_secret, deadline)?;
        Ok(connection)
    }

    pub(super) fn probe_connection(peer_cid: u32, connection: &mut std::fs::File, deadline: Option<Instant>) -> Result<ProbeResult> {
        let health = request(connection, 1, "health", deadline)?;
        if !has_exact_fields(&health, &["id", "op", "status", "value"])
            || health.get("status") != Some(&"ok".to_owned())
            || health.get("value") != Some(&"ready".to_owned())
        {
            bail!("Linux DVM health probe was not ready");
        }
        let inventory = request(connection, 2, "device-inventory", deadline)?;
        if !has_exact_fields(&inventory, &["id", "op", "status", "count"])
            || inventory.get("status") != Some(&"ok".to_owned())
        {
            bail!("Linux DVM inventory probe was not ready");
        }
        let inventory_count = inventory
            .get("count")
            .ok_or_else(|| anyhow!("Linux DVM inventory response omitted count"))?
            .parse::<u32>()
            .context("invalid Linux DVM inventory count")?;
        let drivers = request(connection, 3, "driver-inventory", deadline)?;
        if !has_exact_fields(
            &drivers,
            &[
                "id",
                "op",
                "status",
                "virtio-net",
                "virtio-gpu",
                "display-driver",
                "display-relay",
            ],
        ) || drivers.get("status") != Some(&"ok".to_owned())
        {
            bail!("Linux DVM driver inventory probe was not ready");
        }
        let driver_inventory = DvmDriverInventory {
            virtio_net_bound: parse_driver_inventory_state(&drivers, "virtio-net")?,
            virtio_gpu_bound: parse_driver_inventory_state(&drivers, "virtio-gpu")?,
            display_driver_bound: parse_driver_inventory_state(&drivers, "display-driver")?,
            display_relay_ready: parse_ready_inventory_state(&drivers, "display-relay")?,
        };
        let display = request(connection, 4, "display-evidence-v2", deadline)?;
        let display_evidence = parse_display_evidence(&display)?;
        let block = request(connection, 5, "block-evidence-v1", deadline)?;
        let block_evidence = parse_block_evidence(&block)?;
        Ok(ProbeResult {
            peer_cid,
            inventory_count,
            driver_inventory,
            display_evidence,
            block_evidence,
        })
    }
}

pub(super) fn authenticate_control_connection(
    connection: &std::fs::File,
    contract: &ControlContract,
    secret: &ControlSecret,
    deadline: Option<Instant>,
) -> Result<()> {
    let hello = read_setup_message(connection, deadline)?;
    validate_hello(&hello, contract)?;
    authenticate_control_peer(connection, &hello, secret, deadline)?;
    write_setup_message(connection, &welcome_message(contract), deadline)
}

pub(super) fn relay_authenticated_connection(
    expected_cid: u32,
    connection: &mut std::fs::File,
    deadline: Option<Instant>,
    receiver_timeout: Duration,
    sink: &mut impl RustosInputSink,
    on_ready: impl FnOnce(&ProbeResult) -> Result<()>,
) -> Result<InputRelayResult> {
    let probe = HostControlListener::probe_connection(expected_cid, connection, deadline)?;
    remaining_setup(deadline)?;
    let receiver_deadline = Instant::now()
        .checked_add(receiver_timeout)
        .ok_or_else(|| anyhow!("input receiver deadline overflow"))?;
    sink.wait_for_receiver_ready(deadline.map_or(receiver_deadline, |end| end.min(receiver_deadline)))?;
    let ready = request(connection, INPUT_STREAM_REQUEST_ID, "input-stream", deadline)?;
    if !has_exact_fields(
        &ready,
        &["id", "op", "status", "format", "keyboard", "pointer"],
    ) || ready.get("status") != Some(&"ready".to_owned())
        || ready.get("format") != Some(&"linux-evdev-v3".to_owned())
        || !valid_evdev_endpoint(ready.get("keyboard"))
        || !valid_evdev_endpoint(ready.get("pointer"))
    {
        bail!("Linux DVM did not acknowledge input stream readiness");
    }

    let epoch = new_input_epoch()?;
    remaining_setup(deadline)?;
    if let Err(error) = sink.send_setup_frame(&RustosInputFrame::session_start(epoch)?, deadline) {
        // A doorbell may fail after cursor commit. Preserve the ordered
        // cleanup when the observer confirms that this start made it out.
        if sink.close_host_session_observation(epoch) {
            let _ = sink.send_input_cleanup_frame(&RustosInputFrame::session_end(epoch, 1)?);
            let _ = sink.finish_input_relay();
        }
        return Err(error);
    }
    if let Err(error) = remaining_setup(deadline)
        .and_then(|_| configure_socket_timeout(connection, None))
        .and_then(|_| on_ready(&probe))
    {
        sink.close_host_session_observation(epoch);
        let _ = sink.send_input_cleanup_frame(&RustosInputFrame::session_end(epoch, 1)?);
        let _ = sink.finish_input_relay();
        return Err(error);
    }
    let mut next_sequence = 1_u32;
    let mut forwarded_events = 0_u64;
    let mut pressed_keys = BTreeSet::new();
    let mut pointer_buttons = 0_u8;
    let mut rate = InputRelayRate::new();
    let relay_result = loop {
        if next_sequence > INPUT_RELAY_MAX_SEQUENCE {
            break Err(anyhow!(
                "RustOS input relay sequence budget exhausted; reconnect DVM"
            ));
        }
        let message = match read_message(connection).and_then(|raw| parse_message(&raw)) {
            Ok(message) => message,
            Err(error) => break Err(error),
        };
        let event = match parse_linux_evdev_input_event(
            &message,
            INPUT_STREAM_REQUEST_ID,
            "input-stream",
        ) {
            Ok(event) => event,
            Err(error) => break Err(error),
        };
        if let Err(error) = rate.admit(event) {
            break Err(error);
        }
        let frame: Result<RustosInputFrame> = match event {
            LinuxEvdevInputEvent::Key(event) => {
                if event.value == 0 {
                    pressed_keys.remove(&event.code);
                } else if event.value == 1 {
                    pressed_keys.insert(event.code);
                }
                RustosInputFrame::linux_evdev_key(epoch, next_sequence, event.code, event.value)
                    .map_err(Into::into)
            }
            LinuxEvdevInputEvent::Pointer(event) => {
                pointer_buttons = event.buttons;
                RustosInputFrame::linux_evdev_pointer(
                    epoch,
                    next_sequence,
                    event.dx,
                    event.dy,
                    event.wheel_vertical,
                    event.wheel_horizontal,
                    event.buttons,
                )
                .map_err(Into::into)
            }
            LinuxEvdevInputEvent::PointerPosition(event) => {
                pointer_buttons = event.buttons;
                RustosInputFrame::linux_evdev_pointer_position(
                    epoch,
                    next_sequence,
                    event.x,
                    event.y,
                    event.wheel_vertical,
                    event.wheel_horizontal,
                    event.buttons,
                )
                .map_err(Into::into)
            }
        };
        if let Err(error) = frame.and_then(|frame| sink.send_input_frame(&frame)) {
            break Err(error);
        }
        forwarded_events = forwarded_events.saturating_add(1);
        next_sequence += 1;
    };

    sink.close_host_session_observation(epoch);
    let cleanup = send_input_cleanup(
        sink,
        epoch,
        &mut next_sequence,
        &pressed_keys,
        pointer_buttons,
    )
    .and_then(|()| sink.finish_input_relay());
    match (relay_result, cleanup) {
        (Err(error), Ok(())) => Err(error).context(format!(
            "RustOS input relay failed after forwarding {forwarded_events} events"
        )),
        (Err(error), Err(cleanup_error)) => Err(error).context(format!(
            "RustOS input relay cleanup failed after forwarding {forwarded_events} events: {cleanup_error:#}"
        )),
        (Ok(()), _) => unreachable!("input relay is a continuous stream"),
    }
}


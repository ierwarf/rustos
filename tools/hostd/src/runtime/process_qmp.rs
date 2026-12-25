//! Private QMP socket management, guest shutdown protocol, and pidfd-verified termination.
//!
//! - **Owner:** `hostd::runtime` owns QMP control transport and PID-reuse-safe termination of supervised QEMU processes.
//! - **Boundary:** QMP JSON messages and `/proc/<pid>/stat` fields are bounded and parsed defensively.
//! - **Lifecycle:** Prepare private socket before launch, connect with timeout, request powerdown, fall back to pidfd-verified signal stop.
//! - **Concurrency:** Signal handler sets `TERMINATE_REQUESTED` with Release; polls observe cleanly.
//! - **Failure:** Malformed QMP, mismatched start ticks, or timeout escalate cleanly or report error without killing unrelated PIDs.
//! - **Forbidden:** No signaling a recovered PID without matching `process_start_ticks` and no unbounded QMP reads.
//! - **Evidence:** `tools/hostd/src/runtime/tests.rs`.

use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum StopKind {
    CleanExit,
    Forced,
}

#[derive(Debug)]
pub(super) struct StopResult {
    pub(super) status: ExitStatus,
    pub(super) kind: StopKind,
    pub(super) qmp_failure: Option<String>,
}

pub(super) fn prepare_qmp_socket(runtime_dir: &Path) -> Result<PathBuf> {
    // SAFETY: `geteuid` takes no pointers and has no preconditions.
    let owner = unsafe { libc::geteuid() };
    ensure_trusted_directory(runtime_dir, owner, true)?;
    let path = runtime_dir.join("qmp.sock");
    qmp_server_argument(&path)?;
    match fs::symlink_metadata(&path) {
        Ok(metadata)
            if metadata.file_type().is_socket()
                && metadata.uid() == owner
                && metadata.mode() & 0o077 == 0 =>
        {
            fs::remove_file(&path)
                .with_context(|| format!("remove stale private QMP socket {}", path.display()))?;
            sync_directory(runtime_dir)?;
        }
        Ok(_) => bail!(
            "refusing non-private or non-socket QMP endpoint {}",
            path.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("inspect QMP socket {}", path.display()));
        }
    }
    Ok(path)
}

/// Render a path for use inside a comma-separated QEMU option. QEMU splits
/// option values on `,` (escaped only by doubling), so a path containing one
/// would inject extra properties; refuse it instead.
pub(super) fn qemu_option_path(path: &Path) -> Result<&str> {
    let text = path
        .to_str()
        .ok_or_else(|| anyhow!("QEMU option path {} is not UTF-8", path.display()))?;
    if text.is_empty() || text.contains([',', '\n', '\r', '\0']) {
        bail!("path {text:?} cannot be represented as a QEMU option property");
    }
    Ok(text)
}

pub(super) fn qmp_server_argument(path: &Path) -> Result<String> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.len() > 107 {
        bail!("QMP Unix socket path must fit Linux sockaddr_un");
    }
    if bytes
        .iter()
        .any(|byte| matches!(*byte, b',' | b'\n' | b'\r' | 0))
    {
        bail!("QMP Unix socket path cannot be represented as a QEMU property");
    }
    let path = path
        .to_str()
        .ok_or_else(|| anyhow!("QMP Unix socket path is not UTF-8"))?;
    Ok(format!("unix:{path},server=on,wait=off"))
}

pub(super) fn connect_private_qmp(path: &Path, deadline: Instant) -> Result<UnixStream> {
    let owner = unsafe { libc::geteuid() };
    ensure_trusted_parent(path, owner)?;
    loop {
        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                if !metadata.file_type().is_socket()
                    || metadata.uid() != owner
                    || metadata.mode() & 0o077 != 0
                {
                    bail!(
                        "QMP endpoint {} must be an owner-private Unix socket",
                        path.display()
                    );
                }
                match UnixStream::connect(path) {
                    Ok(stream) => return Ok(stream),
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                        ) => {}
                    Err(error) => {
                        return Err(error)
                            .with_context(|| format!("connect QMP socket {}", path.display()));
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("inspect QMP socket {}", path.display()));
            }
        }
        if Instant::now() >= deadline {
            bail!("private QMP socket {} did not become ready", path.display());
        }
        std::thread::sleep(QMP_CONNECT_RETRY);
    }
}

pub(super) fn read_qmp_message(reader: &mut impl BufRead) -> Result<serde_json::Value> {
    let mut message = Vec::new();
    let count = (&mut *reader)
        .take(QMP_MAX_MESSAGE_BYTES + 1)
        .read_until(b'\n', &mut message)
        .context("read bounded QMP message")?;
    if count == 0 {
        bail!("QMP endpoint closed before a complete response");
    }
    if u64::try_from(count).unwrap_or(u64::MAX) > QMP_MAX_MESSAGE_BYTES {
        bail!("QMP message exceeds 64 KiB bound");
    }
    if !message.ends_with(b"\r\n") {
        bail!("QMP message is not CRLF terminated");
    }
    message.truncate(message.len() - 2);
    let value: serde_json::Value =
        serde_json::from_slice(&message).context("parse QMP JSON object")?;
    if !value.is_object() {
        bail!("QMP message must be a JSON object");
    }
    Ok(value)
}

pub(super) fn write_qmp_command(stream: &mut impl Write, execute: &str, id: &str) -> Result<()> {
    let command = serde_json::json!({"execute": execute, "id": id});
    serde_json::to_writer(&mut *stream, &command).context("encode QMP command")?;
    stream.write_all(b"\r\n")?;
    stream.flush().context("flush QMP command")
}

pub(super) fn require_qmp_response(reader: &mut impl BufRead, expected_id: &str) -> Result<()> {
    for _ in 0..QMP_MAX_MESSAGES {
        let response = read_qmp_message(reader)?;
        if response.get("event").is_some() {
            continue;
        }
        if response.get("id").and_then(serde_json::Value::as_str) != Some(expected_id) {
            bail!("QMP returned an unexpected response id");
        }
        if let Some(error) = response.get("error") {
            bail!("QMP command {expected_id} failed: {error}");
        }
        if response.get("return").is_none() {
            bail!("QMP command {expected_id} response has no return member");
        }
        return Ok(());
    }
    bail!("QMP command {expected_id} exceeded the event/response bound")
}

pub(super) fn request_guest_powerdown(qmp_path: &Path) -> Result<()> {
    let deadline = Instant::now() + QMP_IO_TIMEOUT;
    let mut stream = connect_private_qmp(qmp_path, deadline)?;
    stream.set_read_timeout(Some(QMP_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(QMP_IO_TIMEOUT))?;
    let reader_stream = stream.try_clone().context("clone QMP stream reader")?;
    let mut reader = BufReader::new(reader_stream);
    request_guest_powerdown_protocol(&mut stream, &mut reader)
}

pub(super) fn request_guest_powerdown_protocol(
    stream: &mut impl Write,
    reader: &mut impl BufRead,
) -> Result<()> {
    let greeting = read_qmp_message(reader).context("read QMP server greeting")?;
    if !greeting
        .get("QMP")
        .is_some_and(serde_json::Value::is_object)
    {
        bail!("QMP server greeting lacks the QMP object");
    }
    write_qmp_command(stream, "qmp_capabilities", QMP_CAPABILITIES_ID)?;
    require_qmp_response(reader, QMP_CAPABILITIES_ID)?;
    write_qmp_command(stream, "system_powerdown", QMP_POWERDOWN_ID)?;
    require_qmp_response(reader, QMP_POWERDOWN_ID)?;
    Ok(())
}

pub(super) fn wait_child_exit(child: &mut Child, timeout: Duration) -> Result<Option<ExitStatus>> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(SUPERVISOR_TICK);
    }
}

pub(super) fn stop_child(child: &mut Child, qmp_path: &Path) -> Result<StopResult> {
    if let Some(status) = child.try_wait()? {
        return Ok(StopResult {
            status,
            kind: StopKind::CleanExit,
            qmp_failure: None,
        });
    }
    let qmp_failure = match request_guest_powerdown(qmp_path) {
        Ok(()) => {
            if let Some(status) = wait_child_exit(child, GUEST_SHUTDOWN_GRACE)? {
                return Ok(StopResult {
                    status,
                    kind: StopKind::CleanExit,
                    qmp_failure: None,
                });
            }
            Some("QMP system_powerdown was accepted but QEMU did not exit in 10 seconds".to_owned())
        }
        Err(error) => Some(format!("{error:#}")),
    };
    terminate_process(child.id())?;
    if let Some(status) = wait_child_exit(child, TERMINATE_GRACE)? {
        return Ok(StopResult {
            status,
            kind: StopKind::Forced,
            qmp_failure,
        });
    }
    child.kill().context("SIGKILL supervised DVM")?;
    let status = child.wait().context("reap supervised DVM")?;
    Ok(StopResult {
        status,
        kind: StopKind::Forced,
        qmp_failure,
    })
}

pub(super) fn install_signal_handlers() -> Result<()> {
    let handler = request_termination as *const () as usize;
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        if unsafe { libc::signal(signal, handler) } == libc::SIG_ERR {
            return Err(std::io::Error::last_os_error()).context("install DVM supervisor signal");
        }
    }
    Ok(())
}

pub(super) fn terminate_process(pid: u32) -> Result<()> {
    if unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) } != 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            return Err(error).context(format!("SIGTERM DVM pid {pid}"));
        }
    }
    Ok(())
}

pub(super) fn terminate_recovered_process(pid: u32, expected_start_ticks: u64, qmp_path: &Path) -> Result<()> {
    match process_start_ticks(pid) {
        Ok(actual) if actual != expected_start_ticks => return Ok(()),
        Ok(_) => {}
        Err(error) if is_not_found(&error) => return Ok(()),
        Err(error) => return Err(error).context("inspect recorded DVM process identity"),
    }
    let Some(pidfd) = PidFd::open(pid)? else {
        return Ok(());
    };
    // Close the check/open race: if the numeric PID changed identity before
    // pidfd_open, the descriptor may refer to an unrelated process. Never
    // signal it unless the post-open /proc identity still matches the record.
    match process_start_ticks(pid) {
        Ok(actual) if actual != expected_start_ticks => return Ok(()),
        Ok(_) => {}
        Err(error) if is_not_found(&error) => return Ok(()),
        Err(error) => return Err(error).context("revalidate recorded DVM process identity"),
    }
    if request_guest_powerdown(qmp_path).is_ok() && pidfd.wait_exited(GUEST_SHUTDOWN_GRACE)? {
        return Ok(());
    }
    pidfd.send_signal(libc::SIGTERM)?;
    if pidfd.wait_exited(TERMINATE_GRACE)? {
        return Ok(());
    }
    pidfd.send_signal(libc::SIGKILL)?;
    if pidfd.wait_exited(TERMINATE_GRACE)? {
        return Ok(());
    }
    bail!("DVM pid {pid} remained live after bounded pidfd SIGKILL")
}

pub(super) struct PidFd(OwnedFd);

impl PidFd {
    pub(super) fn open(pid: u32) -> Result<Option<Self>> {
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0_u32) };
        if fd < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ESRCH) {
                return Ok(None);
            }
            return Err(error).context("pidfd_open recorded DVM process");
        }
        Ok(Some(Self(unsafe { OwnedFd::from_raw_fd(fd as i32) })))
    }

    fn send_signal(&self, signal: libc::c_int) -> Result<()> {
        let result = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.0.as_raw_fd(),
                signal,
                std::ptr::null::<libc::siginfo_t>(),
                0_u32,
            )
        };
        if result < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error).context("pidfd_send_signal recorded DVM process");
            }
        }
        Ok(())
    }

    pub(super) fn wait_exited(&self, timeout: Duration) -> Result<bool> {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let timeout_ms = remaining.as_millis().min(i32::MAX as u128) as i32;
            let mut descriptor = libc::pollfd {
                fd: self.0.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let result = unsafe { libc::poll(&mut descriptor, 1, timeout_ms) };
            if result > 0 {
                return Ok(descriptor.revents & (libc::POLLIN | libc::POLLHUP) != 0);
            }
            if result == 0 {
                return Ok(false);
            }
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EINTR) {
                return Err(error).context("poll recorded DVM pidfd");
            }
            if Instant::now() >= deadline {
                return Ok(false);
            }
        }
    }
}

pub(super) fn wait_for_process_start(pid: u32, timeout: Duration) -> Result<u64> {
    let deadline = Instant::now() + timeout;
    loop {
        match process_start_ticks(pid) {
            Ok(start) => return Ok(start),
            Err(error) if Instant::now() < deadline => {
                let _ = error;
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error).context("DVM process identity did not appear"),
        }
    }
}

pub(super) fn process_start_ticks(pid: u32) -> Result<u64> {
    let source = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let end = source
        .rfind(')')
        .ok_or_else(|| anyhow!("malformed /proc/{pid}/stat"))?;
    let fields = source[end + 1..].split_whitespace().collect::<Vec<_>>();
    fields
        .get(19)
        .ok_or_else(|| anyhow!("missing /proc/{pid}/stat starttime"))?
        .parse()
        .context("invalid process starttime")
}


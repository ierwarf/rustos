//! Cloud Hypervisor terminates the guest's AF_VSOCK connection on a Unix
//! socket in the launch directory. Linux peer credentials identify the exact
//! VMM child; the guest still has to pass the same contract and HMAC as QEMU.

use super::{
    ControlContract, ControlSecret, HostControlListener, InputRelayResult, ProbeResult,
    RustosInputSink, authenticate_control_connection, relay_authenticated_connection,
    remaining_setup,
};
use anyhow::{Context, Result, anyhow, bail};
use std::fs::{self, File};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub struct CloudHypervisorControlListener {
    listener: UnixListener,
    contract: ControlContract,
    secret: ControlSecret,
    guest_cid: u32,
}

impl CloudHypervisorControlListener {
    /// The caller owns a fresh private directory for this launch and retains
    /// it until both the listener and VMM child have been released.
    pub fn bind(
        socket_base: &Path,
        guest_cid: u32,
        contract: ControlContract,
        secret: ControlSecret,
    ) -> Result<Self> {
        if guest_cid <= 2 || !socket_base.is_absolute() || socket_base.file_name().is_none() {
            bail!("invalid Cloud Hypervisor DVM endpoint or CID");
        }
        let parent = socket_base.parent().context("missing vsock directory")?;
        let metadata = fs::symlink_metadata(parent)?;
        // SAFETY: no arguments and no pointers.
        if !metadata.is_dir()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o077 != 0
        {
            bail!("Cloud Hypervisor vsock directory must be owner-private");
        }
        // The guest initiates: Cloud Hypervisor dials <socket_base>_<port>.
        // Keep socket paths lossless and never unlink a pre-existing endpoint.
        let mut socket = socket_base.as_os_str().to_owned();
        socket.push(format!("_{}", secret.control_port()));
        let listener = UnixListener::bind(PathBuf::from(socket))
            .context("bind private Cloud Hypervisor DVM control socket")?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            contract,
            secret,
            guest_cid,
        })
    }

    fn accept_authenticated(
        &self,
        expected_pid: libc::pid_t,
        deadline: Option<Instant>,
    ) -> Result<File> {
        if expected_pid <= 0 {
            bail!("missing Cloud Hypervisor VMM child PID for peer credential check");
        }
        let stream = loop {
            wait_for_connection(&self.listener, deadline)?;
            match self.listener.accept() {
                Ok((stream, _)) if matches_vmm(&stream, expected_pid)? => break stream,
                Ok(_) => continue,
                Err(err)
                    if err.kind() == std::io::ErrorKind::WouldBlock
                        || err.kind() == std::io::ErrorKind::Interrupted =>
                {
                    continue;
                }
                Err(err) => return Err(err).context("accept Cloud Hypervisor DVM control"),
            }
        };
        stream.set_nonblocking(false)?;
        let connection = File::from(OwnedFd::from(stream));
        authenticate_control_connection(&connection, &self.contract, &self.secret, deadline)?;
        Ok(connection)
    }

    /// The caller must retain the exact `Child` unreaped through this probe,
    /// so its PID cannot be recycled. CID is the launch-configured guest CID,
    /// not a claim from the Unix stream; peer identity comes from SO_PEERCRED.
    pub fn probe_once(
        &self,
        child: &std::process::Child,
        timeout: Duration,
    ) -> Result<ProbeResult> {
        let expected_pid = libc::pid_t::try_from(child.id()).context("invalid VMM PID")?;
        let deadline = Some(
            Instant::now()
                .checked_add(timeout)
                .ok_or_else(|| anyhow!("probe deadline overflow"))?,
        );
        let mut connection = self.accept_authenticated(expected_pid, deadline)?;
        HostControlListener::probe_connection(self.guest_cid, &mut connection, deadline)
    }

    /// Authenticate one DVM control connection by VMM peer PID and relay its
    /// input stream into `sink` after reporting readiness via `on_ready`.
    pub fn relay_input_once_with_ready(
        &self,
        expected_pid: libc::pid_t,
        setup_timeout: Duration,
        receiver_timeout: Duration,
        sink: &mut impl RustosInputSink,
        on_ready: impl FnOnce(&ProbeResult) -> Result<()>,
    ) -> Result<InputRelayResult> {
        let deadline = Some(
            Instant::now()
                .checked_add(setup_timeout)
                .ok_or_else(|| anyhow!("input relay setup deadline overflow"))?,
        );
        let mut connection = self.accept_authenticated(expected_pid, deadline)?;
        relay_authenticated_connection(
            self.guest_cid,
            &mut connection,
            deadline,
            receiver_timeout,
            sink,
            on_ready,
        )
    }

    /// Interactive-session variant with bounded authentication/setup and open idle stream.
    pub fn relay_input_once_unbounded(
        &self,
        expected_pid: libc::pid_t,
        sink: &mut impl RustosInputSink,
    ) -> Result<InputRelayResult> {
        self.relay_input_once_with_ready(
            expected_pid,
            Duration::from_secs(5),
            Duration::from_secs(30),
            sink,
            |_| Ok(()),
        )
    }
}

fn wait_for_connection(listener: &UnixListener, deadline: Option<Instant>) -> Result<()> {
    loop {
        let remaining = remaining_setup(deadline)?.context("missing Unix control deadline")?;
        let timeout_ms = remaining
            .as_micros()
            .div_ceil(1_000)
            .clamp(1, i32::MAX as u128) as i32;
        let mut descriptor = libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: a live one-element pollfd for this call; the listener owns fd.
        let result = unsafe { libc::poll(&mut descriptor, 1, timeout_ms) };
        if result > 0 {
            if descriptor.revents & libc::POLLIN != 0 {
                return Ok(());
            }
            bail!("Cloud Hypervisor listener closed without a connection");
        }
        if result < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::Interrupted {
                return Err(err).context("poll Cloud Hypervisor DVM control");
            }
        }
    }
}

fn matches_vmm(stream: &UnixStream, expected_pid: libc::pid_t) -> Result<bool> {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: writable credentials and length are valid for getsockopt.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut credentials).cast(),
            &mut len,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error())
            .context("read Cloud Hypervisor peer credentials");
    }
    // SAFETY: no arguments and no pointers.
    Ok(len as usize == size_of::<libc::ucred>()
        && credentials.pid == expected_pid
        && credentials.uid == unsafe { libc::geteuid() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloud_hypervisor_refuses_public_control_directory() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755))?;
        let secret = ControlSecret::from_bytes([7; 32])?;
        let contract = ControlContract {
            protocol: String::new(),
            state: String::new(),
            transport: String::new(),
            authentication: String::new(),
            capabilities: Vec::new(),
        };
        let result =
            CloudHypervisorControlListener::bind(&dir.path().join("vsock"), 3, contract, secret);
        assert!(matches!(result, Err(err) if err.to_string().contains("owner-private")));
        assert!(fs::read_dir(dir.path())?.next().is_none());
        Ok(())
    }

    #[test]
    fn cloud_hypervisor_matches_exact_unix_peer_pid() -> Result<()> {
        let (stream, _peer) = UnixStream::pair()?;
        let pid = libc::pid_t::try_from(std::process::id())?;
        assert!(matches_vmm(&stream, pid)?);
        assert!(!matches_vmm(&stream, 0)?);
        Ok(())
    }
}

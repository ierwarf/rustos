//! Gated QEMU launch, readiness monitoring, and binary/memlock verification.
//!
//! - **Owner:** `hostd::runtime` owns constructing the restricted QEMU command line and verifying guest readiness evidence.
//! - **Boundary:** Control-plane evidence, block aperture headers, and QEMU binary paths are untrusted until validated.
//! - **Lifecycle:** Child launches paused on a gate pipe, passes host checks, executes after gate release, and is monitored until ready or stopped.
//! - **Concurrency:** Process-local launch gate fd and bounded polling timeouts.
//! - **Failure:** Missing evidence, epoch mismatch, insufficient memlock, or child exit fail closed.
//! - **Forbidden:** No ungated QEMU exec and no accepting unauthenticated display/storage readiness.
//! - **Evidence:** `tools/hostd/src/runtime/tests.rs`.

use super::*;

pub(super) struct QemuLaunchInputs<'a> {
    pub(super) qemu: &'a Path,
    pub(super) lease: &'a VfioLeaseRecord,
    pub(super) artifacts: &'a VerifiedArtifacts,
    pub(super) display_bdf: &'a str,
    pub(super) amd_vfct: Option<&'a AmdVfctArtifact>,
    pub(super) secret: &'a Path,
    pub(super) display_doorbell: &'a Path,
    pub(super) display_pixels: &'a Path,
    pub(super) runtime_dir: &'a Path,
    pub(super) qmp_path: &'a Path,
}

pub(super) fn spawn_qemu_gated(inputs: QemuLaunchInputs<'_>) -> Result<(Child, UnixStream)> {
    let QemuLaunchInputs {
        qemu,
        lease,
        artifacts,
        display_bdf,
        amd_vfct,
        secret,
        display_doorbell,
        display_pixels,
        runtime_dir,
        qmp_path,
    } = inputs;
    let serial = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(runtime_dir.join("serial.log"))?;
    let stderr = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(runtime_dir.join("qemu.stderr.log"))?;
    let qmp_argument = qmp_server_argument(qmp_path)?;
    let (parent_gate, child_gate) = UnixStream::pair().context("create DVM launch gate")?;
    let parent_gate_fd = parent_gate.as_raw_fd();
    let child_gate_fd = child_gate.as_raw_fd();
    let mut command = Command::new(std::env::current_exe()?);
    command
        .arg("__exec-gated")
        .arg(child_gate_fd.to_string())
        .arg(qemu);
    command
        .arg("-name")
        .arg(format!("rustos-dvm-{}", lease.domain_id))
        .args([
            "-machine",
            "q35,accel=kvm",
            "-cpu",
            "host",
            "-m",
            DVM_GUEST_MEMORY,
            "-smp",
            "2",
        ])
        .args(["-object", "iommufd,id=iommufd0"])
        .arg("-kernel")
        .arg(&artifacts.kernel)
        .arg("-initrd")
        .arg(&artifacts.rootfs)
        .args([
            "-append",
            "console=ttyS0 preempt=full printk.devkmsg=on",
            "-display",
            "none",
            "-vga",
            "none",
            "-no-reboot",
            "-nodefaults",
        ])
        .arg("-qmp")
        .arg(qmp_argument)
        .arg("-serial")
        .arg("stdio")
        .arg("-device")
        .arg(format!("vhost-vsock-pci,guest-cid={}", lease.dvm_guest_cid))
        .arg("-fw_cfg")
        .arg(format!(
            "name=opt/rustos/dvm-control-secret,file={}",
            qemu_option_path(secret)?
        ))
        .arg("-chardev")
        .arg(format!(
            "socket,id=dvm-display-doorbell,path={}",
            qemu_option_path(display_doorbell)?
        ))
        .args([
            "-device",
            "ivshmem-doorbell,vectors=2,chardev=dvm-display-doorbell",
        ])
        .arg("-object")
        .arg(format!(
            "memory-backend-file,id=dvm-display-pixels,mem-path={},size={DVM_PIXEL_BYTES},share=on,readonly=on,rom=on",
            qemu_option_path(display_pixels)?
        ))
        .arg("-device")
        .arg(format!(
            "virtio-pmem-pci,id=dvm-display-pmem,memdev=dvm-display-pixels,memaddr={DVM_PIXEL_PHYS}"
        ))
        .stdin(Stdio::null())
        .stdout(Stdio::from(serial))
        .stderr(Stdio::from(stderr));
    if let Some(vfct) = amd_vfct {
        let path = vfct
            .path
            .to_str()
            .ok_or_else(|| anyhow!("AMD VFCT path is not UTF-8"))?;
        if path.contains([',', '\n', '\r']) {
            bail!("AMD VFCT path cannot be represented as a QEMU ACPI table property");
        }
        if vfct.size < ACPI_VFCT_HEADER_BYTES || vfct.sha256.len() != 64 {
            bail!("private AMD VFCT snapshot metadata is invalid");
        }
        command.arg("-acpitable").arg(format!("file={path}"));
    }
    for bdf in lease.original_drivers.keys() {
        let mut device = format!("vfio-pci,host={bdf},iommufd=iommufd0");
        if bdf == display_bdf && amd_vfct.is_some() {
            device.push_str(",addr=");
            device.push_str(AMDGPU_QEMU_PCI_ADDRESS);
        }
        command.arg("-device").arg(device);
    }
    // The wrapper execs first so Command::spawn can return. It cannot exec
    // QEMU until the parent durably records its process identity and releases
    // the inherited gate. EOF makes the wrapper exit without executing QEMU.
    unsafe {
        command.pre_exec(move || {
            for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
                libc::signal(signal, libc::SIG_DFL);
            }
            libc::umask(0o077);
            libc::close(parent_gate_fd);
            if libc::fcntl(child_gate_fd, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command
        .spawn()
        .context("start gated supervised Linux DVM")?;
    drop(child_gate);
    Ok((child, parent_gate))
}

pub(super) fn spawn_storage_qemu_gated(
    qemu: &Path,
    lease: &VfioLeaseRecord,
    artifacts: &VerifiedArtifacts,
    secret: &Path,
    block_doorbell: &Path,
    runtime_dir: &Path,
    qmp_path: &Path,
) -> Result<(Child, UnixStream)> {
    let serial = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(runtime_dir.join("serial.log"))?;
    let stderr = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(runtime_dir.join("qemu.stderr.log"))?;
    let qmp_argument = qmp_server_argument(qmp_path)?;
    let (parent_gate, child_gate) = UnixStream::pair().context("create storage-DVM launch gate")?;
    let parent_gate_fd = parent_gate.as_raw_fd();
    let child_gate_fd = child_gate.as_raw_fd();
    let mut command = Command::new(std::env::current_exe()?);
    command
        .arg("__exec-gated")
        .arg(child_gate_fd.to_string())
        .arg(qemu);
    command
        .arg("-name")
        .arg(format!("rustos-dvm-{}", lease.domain_id))
        .args([
            "-machine",
            "q35,accel=kvm",
            "-cpu",
            "host",
            "-m",
            DVM_GUEST_MEMORY,
            "-smp",
            "2",
        ])
        .args(["-object", "iommufd,id=iommufd0"])
        .arg("-kernel")
        .arg(&artifacts.kernel)
        .arg("-initrd")
        .arg(&artifacts.rootfs)
        .args([
            "-append",
            "console=ttyS0 preempt=full printk.devkmsg=on",
            "-display",
            "none",
            "-vga",
            "none",
            "-no-reboot",
            "-nodefaults",
        ])
        .arg("-qmp")
        .arg(qmp_argument)
        .arg("-serial")
        .arg("stdio")
        .arg("-device")
        .arg(format!("vhost-vsock-pci,guest-cid={}", lease.dvm_guest_cid))
        .arg("-fw_cfg")
        .arg(format!(
            "name=opt/rustos/dvm-control-secret,file={}",
            qemu_option_path(secret)?
        ))
        .arg("-chardev")
        .arg(format!(
            "socket,id=dvm-block-doorbell,path={}",
            qemu_option_path(block_doorbell)?
        ))
        .args([
            "-device",
            "ivshmem-doorbell,vectors=1,chardev=dvm-block-doorbell",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::from(serial))
        .stderr(Stdio::from(stderr));
    for bdf in lease.original_drivers.keys() {
        command
            .arg("-device")
            .arg(format!("vfio-pci,host={bdf},iommufd=iommufd0"));
    }
    unsafe {
        command.pre_exec(move || {
            for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
                libc::signal(signal, libc::SIG_DFL);
            }
            libc::umask(0o077);
            libc::close(parent_gate_fd);
            if libc::fcntl(child_gate_fd, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command
        .spawn()
        .context("start gated supervised Linux storage DVM")?;
    drop(child_gate);
    Ok((child, parent_gate))
}

pub(super) fn validate_storage_probe(
    probe: &rustos_driver_domain_host::ProbeResult,
    policy: &rustos_driver_domain_host::PhysicalStoragePolicy,
    binding: &rustos_driver_domain_host::StorageLeaseBinding,
) -> Result<()> {
    if probe.display_evidence.is_some() {
        bail!("storage-only DVM unexpectedly published display evidence");
    }
    let evidence = probe
        .block_evidence
        .as_ref()
        .ok_or_else(|| anyhow!("physical block evidence is unavailable"))?;
    policy.validate_evidence(evidence, binding.generation(), binding.block_name())?;
    let header =
        crate::storage::inspect_storage_aperture(binding.aperture_path(), binding.generation())?;
    if !storage_epoch_identity_matches(&header, binding.epoch_identity_sha256())
        || header.flags & (DVM_BLOCK_FLAG_RUSTOS_READY | DVM_BLOCK_FLAG_DVM_READY)
            != DVM_BLOCK_FLAG_RUSTOS_READY | DVM_BLOCK_FLAG_DVM_READY
        || !block_evidence_matches_aperture(header, evidence)
    {
        bail!("authenticated DVM block evidence does not match the live shared aperture");
    }
    Ok(())
}

pub(super) fn storage_epoch_identity_matches(header: &DvmBlockHeader, expected_sha256: &str) -> bool {
    crate::storage::storage_epoch_identity_sha256(header) == expected_sha256
}

pub(super) fn block_evidence_matches_aperture(header: DvmBlockHeader, evidence: &DvmBlockEvidence) -> bool {
    header.capacity_sectors == evidence.capacity_sectors
        && header.logical_block_size == evidence.logical_block_size
        && header.physical_block_size == evidence.physical_block_size
        && header.features == evidence.features
        && (header.flags & DVM_BLOCK_FLAG_READ_ONLY != 0) == evidence.read_only
}

pub(super) fn wait_for_storage_readiness(
    listener: &HostControlListener,
    timeout: Duration,
    policy: &rustos_driver_domain_host::PhysicalStoragePolicy,
    binding: &rustos_driver_domain_host::StorageLeaseBinding,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    let mut last_reason = "no authenticated DVM probe".to_owned();
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match listener.probe_once(remaining.min(HEALTH_TIMEOUT)) {
            Ok(probe) => match validate_storage_probe(&probe, policy, binding) {
                Ok(()) => return Ok(()),
                Err(error) => last_reason = format!("{error:#}"),
            },
            Err(error) => last_reason = format!("{error:#}"),
        }
        std::thread::sleep(SUPERVISOR_TICK);
    }
    bail!("DVM failed authenticated physical-storage readiness: {last_reason}")
}

pub(super) fn monitor_storage_child(
    child: &mut Child,
    record: &mut RuntimeRecord,
    store: &RuntimeStore,
    listener: &HostControlListener,
    policy: &rustos_driver_domain_host::PhysicalStoragePolicy,
    binding: &rustos_driver_domain_host::StorageLeaseBinding,
    qmp_path: &Path,
) -> Result<ExitStatus> {
    let mut next_health = Instant::now() + HEALTH_INTERVAL;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if TERMINATE_REQUESTED.load(Ordering::Acquire) {
            record.state = RuntimeState::Stopping;
            store.write_record(record)?;
            let stopped = stop_child(child, qmp_path)?;
            if stopped.kind != StopKind::CleanExit {
                bail!(
                    "storage DVM required forced termination after bounded ACPI shutdown: {}",
                    stopped
                        .qmp_failure
                        .as_deref()
                        .unwrap_or("unknown QMP failure")
                );
            }
            return Ok(stopped.status);
        }
        if Instant::now() >= next_health {
            let probe = listener
                .probe_once(HEALTH_TIMEOUT)
                .context("storage DVM lost authenticated health")?;
            validate_storage_probe(&probe, policy, binding)?;
            next_health = Instant::now() + HEALTH_INTERVAL;
        }
        std::thread::sleep(SUPERVISOR_TICK);
    }
}

pub(super) fn monitor_child(
    child: &mut Child,
    record: &mut RuntimeRecord,
    store: &RuntimeStore,
    listener: &HostControlListener,
    display_policy: &PhysicalDisplayPolicy,
    mut display_sample_sequence: u64,
    qmp_path: &Path,
) -> Result<ExitStatus> {
    let mut next_health = Instant::now() + HEALTH_INTERVAL;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if TERMINATE_REQUESTED.load(Ordering::Acquire) {
            record.state = RuntimeState::Stopping;
            store.write_record(record)?;
            let stopped = stop_child(child, qmp_path)?;
            if stopped.kind != StopKind::CleanExit {
                bail!(
                    "DVM required forced termination after bounded ACPI shutdown: {}",
                    stopped
                        .qmp_failure
                        .as_deref()
                        .unwrap_or("unknown QMP failure")
                );
            }
            return Ok(stopped.status);
        }
        if Instant::now() >= next_health {
            let probe = listener
                .probe_once(HEALTH_TIMEOUT)
                .context("DVM lost authenticated health")?;
            if !probe.driver_inventory.display_driver_bound
                || !probe.driver_inventory.display_relay_ready
            {
                bail!("DVM lost direct display driver/relay readiness");
            }
            let evidence = probe
                .display_evidence
                .as_ref()
                .ok_or_else(|| anyhow!("DVM lost physical display evidence"))?;
            display_policy.validate_evidence(evidence)?;
            if evidence.sample_sequence <= display_sample_sequence {
                bail!(
                    "DVM physical display evidence stopped advancing sequence={} previous={}",
                    evidence.sample_sequence,
                    display_sample_sequence
                );
            }
            display_sample_sequence = evidence.sample_sequence;
            next_health = Instant::now() + HEALTH_INTERVAL;
        }
        std::thread::sleep(SUPERVISOR_TICK);
    }
}

pub(super) fn wait_for_display_readiness(
    listener: &HostControlListener,
    timeout: Duration,
    display_policy: &PhysicalDisplayPolicy,
) -> Result<u64> {
    let deadline = Instant::now() + timeout;
    let mut last_reason = "no authenticated DVM probe".to_owned();
    let mut last_sequence = 0_u64;
    let mut consecutive_samples = 0_u32;
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let attempt_timeout = remaining.min(HEALTH_TIMEOUT);
        match listener.probe_once(attempt_timeout) {
            Ok(probe)
                if probe.driver_inventory.display_driver_bound
                    && probe.driver_inventory.display_relay_ready =>
            {
                match probe.display_evidence.as_ref() {
                    Some(evidence) => match display_policy.validate_evidence(evidence) {
                        Ok(()) if evidence.sample_sequence == last_sequence => {}
                        Ok(()) => {
                            consecutive_samples = if last_sequence == 0
                                || last_sequence.checked_add(1) == Some(evidence.sample_sequence)
                            {
                                consecutive_samples + 1
                            } else {
                                1
                            };
                            last_sequence = evidence.sample_sequence;
                            if consecutive_samples >= display_policy.required_consecutive_samples()
                            {
                                return Ok(last_sequence);
                            }
                        }
                        Err(error) => {
                            consecutive_samples = 0;
                            last_reason = format!("{error:#}");
                        }
                    },
                    None => {
                        consecutive_samples = 0;
                        last_reason = "physical display evidence unavailable".to_owned();
                    }
                }
            }
            Ok(_) => {
                consecutive_samples = 0;
                last_reason = "display driver or direct relay not ready".to_owned();
            }
            Err(error) => {
                consecutive_samples = 0;
                last_reason = format!("{error:#}");
            }
        }
        std::thread::sleep(SUPERVISOR_TICK);
    }
    bail!(
        "DVM failed authenticated physical-display readiness after {consecutive_samples} consecutive samples: {last_reason}"
    )
}


pub(super) fn verify_qemu(path: &Path) -> Result<(PathBuf, String)> {
    let canonical = trusted_canonical_regular_file(path, 0)?;
    let digest = sha256_file(&canonical)?;
    Ok((canonical, digest))
}

pub(super) fn memlock_budget_is_adequate(limit: libc::rlim_t) -> bool {
    limit == libc::RLIM_INFINITY || limit >= DVM_REQUIRED_MEMLOCK_BYTES
}

pub(super) fn verify_qemu_memlock_budget() -> Result<()> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) } != 0 {
        return Err(std::io::Error::last_os_error()).context("read QEMU memlock resource limit");
    }
    if !memlock_budget_is_adequate(limit.rlim_cur) {
        bail!(
            "physical DVM requires RLIMIT_MEMLOCK soft limit >= {} bytes (observed {}) before VFIO mutation",
            DVM_REQUIRED_MEMLOCK_BYTES,
            limit.rlim_cur
        );
    }
    Ok(())
}

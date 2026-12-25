//! Physical display and storage DVM supervision and crash recovery orchestration.
//!
//! - **Owner:** `hostd::runtime` owns end-to-end supervision, recovery group locking, and VFIO rollback/restoration.
//! - **Boundary:** Runtime records, VFIO lease state, and child exit status are verified before reset or restore.
//! - **Lifecycle:** Claim recovery lock, prepare artifacts and lease, spawn gated QEMU, monitor readiness, stop and restore.
//! - **Concurrency:** Exclusive lockfile per IOMMU group prevents concurrent recovery races.
//! - **Failure:** Any readiness, launch, or activation failure retains quarantine/lease records for recovery rather than dropping ownership.
//! - **Forbidden:** No resetting an active/unstopped group and no silently discarding VFIO restore errors.
//! - **Evidence:** `tools/hostd/src/runtime/tests.rs`.

use super::*;

pub struct SuperviseConfig<'a> {
    pub qemu: &'a Path,
    pub artifact_manifest: &'a Path,
    pub device_policy: &'a Path,
    pub display_doorbell: &'a Path,
    pub display_pixels: &'a Path,
    pub setup_timeout: Duration,
}

pub struct StorageSuperviseConfig<'a> {
    pub qemu: &'a Path,
    pub artifact_manifest: &'a Path,
    pub device_policy: &'a Path,
    pub block_doorbell: &'a Path,
    pub block_aperture: &'a Path,
    pub setup_timeout: Duration,
}

pub fn supervise_domain(
    lease: &mut VfioLeaseRecord,
    sysfs_root: &Path,
    store: &RuntimeStore,
    config: SuperviseConfig<'_>,
) -> Result<ExitStatus> {
    if lease.state != VfioLeaseState::Active {
        bail!("DVM supervision requires an active VFIO lease");
    }
    let intent = store.load(&lease.domain_id)?;
    if intent.state != RuntimeState::Prelaunch || !intent.matches(lease) {
        bail!("DVM supervision requires the exact unreleased prelaunch intent");
    }
    if lease.storage_handoff().is_some() {
        bail!("display DVM supervision rejects a storage-bound VFIO lease");
    }
    lease.authorization_valid_at(current_unix_time()?)?;
    let owner = unsafe { libc::geteuid() };
    let artifact_manifest = trusted_canonical_regular_file(config.artifact_manifest, owner)?;
    let device_policy = trusted_canonical_regular_file(config.device_policy, owner)?;
    verify_sha256_file(&artifact_manifest, lease.dvm_artifact_manifest_sha256()?)?;
    verify_sha256_file(&device_policy, lease.device_policy_sha256()?)?;
    let policy = DriverDomainPolicy::from_env_file(&device_policy)?;
    let validated = ValidatedLease {
        domain_id: lease.domain_id.clone(),
        dvm_guest_cid: lease.dvm_guest_cid,
        iommu_group: lease.iommu_group,
        pci_bdfs: lease.original_drivers.keys().cloned().collect(),
    };
    policy.validate_for_lease(&validated)?;
    if policy.transport_for(DeviceClass::Display) != DeviceTransport::DisplayDmaBufKms
        || policy.transport_for(DeviceClass::Network) != DeviceTransport::Disabled
        || policy.transport_for(DeviceClass::Block) != DeviceTransport::Disabled
    {
        bail!("supervised physical DVM requires display-dmabuf-kms with network/block disabled");
    }
    let physical_display = policy
        .physical_display()
        .ok_or_else(|| anyhow!("supervised physical DVM requires device policy schema 3"))?
        .clone();
    let display_bdf =
        validate_physical_display_identity(&validated, sysfs_root, &physical_display)?;
    if lease
        .original_drivers
        .get(&display_bdf)
        .and_then(Option::as_deref)
        != Some(physical_display.driver())
    {
        bail!("durable VFIO lease does not retain the signed physical display driver");
    }
    ensure_private_socket(config.display_doorbell)?;
    let (qemu, qemu_sha256) = verify_qemu(config.qemu)?;
    if qemu_sha256 != policy.qemu_sha256() {
        bail!("production QEMU digest does not match the signed device policy");
    }
    verify_qemu_memlock_budget()?;
    probe_iommufd()?;
    let artifacts = verify_artifacts(&artifact_manifest)?;
    prepare_dma_pinnable_pixel_file(config.display_pixels)?;
    let contract = artifacts.control.clone();
    let secret = ControlSecret::random()?;
    let secret_path = store.write_secret(&lease.domain_id, &secret)?;
    let listener = HostControlListener::bind(lease.dvm_guest_cid, contract, secret)?;
    let runtime_dir = store.prepare_domain_dir(&lease.domain_id)?;
    let amd_vfct = if physical_display.driver() == "amdgpu" {
        match prepare_amdgpu_vfct(sysfs_root, &display_bdf, &runtime_dir) {
            Ok(artifact) => Some(artifact),
            Err(error) => {
                return Err(error).context("prepare exact host AMD VFCT before device reset");
            }
        }
    } else {
        None
    };
    let qmp_path = match prepare_qmp_socket(&runtime_dir) {
        Ok(path) => path,
        Err(error) => {
            return Err(error).context("prepare private QMP shutdown endpoint");
        }
    };

    let mut ops = SysfsVfioOps::new(sysfs_root);
    reset_vfio_group(lease, &mut ops)?;
    // Clear before installing so a termination request delivered right after
    // installation is not discarded.
    TERMINATE_REQUESTED.store(false, Ordering::Release);
    install_signal_handlers()?;
    let (mut child, mut launch_gate) = match spawn_qemu_gated(QemuLaunchInputs {
        qemu: &qemu,
        lease,
        artifacts: &artifacts,
        display_bdf: &display_bdf,
        amd_vfct: amd_vfct.as_ref(),
        secret: &secret_path,
        display_doorbell: config.display_doorbell,
        display_pixels: config.display_pixels,
        runtime_dir: &runtime_dir,
        qmp_path: &qmp_path,
    }) {
        Ok(child) => child,
        Err(start_error) => {
            return Err(start_error).context("gated DVM spawn failed; recovery required");
        }
    };
    let run_result = (|| {
        let process_start_ticks = wait_for_process_start(child.id(), config.setup_timeout)?;
        let mut record = RuntimeRecord {
            state: RuntimeState::Starting,
            domain_id: lease.domain_id.clone(),
            dvm_guest_cid: lease.dvm_guest_cid,
            iommu_group: lease.iommu_group,
            pid: child.id(),
            process_start_ticks,
            boot_id: current_boot_id()?,
            launched_at_unix: current_unix_time()?,
            qemu_sha256,
            artifact_manifest_sha256: lease.dvm_artifact_manifest_sha256()?.to_owned(),
            device_policy_sha256: lease.device_policy_sha256()?.to_owned(),
            release_manifest_sha256: lease.release_manifest_sha256()?.to_owned(),
        };
        store.write_record(&record)?;
        launch_gate
            .write_all(&[1])
            .context("release durably recorded DVM launch gate")?;
        drop(launch_gate);
        let display_sample_sequence =
            wait_for_display_readiness(&listener, config.setup_timeout, &physical_display)?;
        record.state = RuntimeState::Ready;
        store.write_record(&record)?;
        let status = monitor_child(
            &mut child,
            &mut record,
            store,
            &listener,
            &physical_display,
            display_sample_sequence,
            &qmp_path,
        )?;
        require_successful_child_exit(status)
    })();
    ensure_stopped_before_recovery(&run_result, || stop_child(&mut child, &qmp_path))?;
    run_result.context("DVM quarantined; explicit recovery required")
}

pub fn supervise_storage_domain(
    lease: &mut VfioLeaseRecord,
    sysfs_root: &Path,
    store: &RuntimeStore,
    config: StorageSuperviseConfig<'_>,
) -> Result<ExitStatus> {
    if lease.state != VfioLeaseState::Active {
        bail!("storage DVM supervision requires an active VFIO lease");
    }
    let intent = store.load(&lease.domain_id)?;
    if intent.state != RuntimeState::Prelaunch || !intent.matches(lease) {
        bail!("storage supervision requires the exact unreleased prelaunch intent");
    }
    lease.authorization_valid_at(current_unix_time()?)?;
    let binding = lease
        .storage_handoff()
        .ok_or_else(|| anyhow!("storage DVM lease lacks a durable aperture epoch"))?
        .clone();
    let owner = unsafe { libc::geteuid() };
    let artifact_manifest = trusted_canonical_regular_file(config.artifact_manifest, owner)?;
    let device_policy = trusted_canonical_regular_file(config.device_policy, owner)?;
    verify_sha256_file(&artifact_manifest, lease.dvm_artifact_manifest_sha256()?)?;
    verify_sha256_file(&device_policy, lease.device_policy_sha256()?)?;
    let policy = DriverDomainPolicy::from_env_file(&device_policy)?;
    let validated = ValidatedLease {
        domain_id: lease.domain_id.clone(),
        dvm_guest_cid: lease.dvm_guest_cid,
        iommu_group: lease.iommu_group,
        pci_bdfs: lease.original_drivers.keys().cloned().collect(),
    };
    policy.validate_for_lease(&validated)?;
    if policy.transport_for(DeviceClass::Block) != DeviceTransport::BlockRingMsix
        || policy.transport_for(DeviceClass::Input) != DeviceTransport::Disabled
        || policy.transport_for(DeviceClass::Network) != DeviceTransport::Disabled
        || policy.transport_for(DeviceClass::Display) != DeviceTransport::Disabled
    {
        bail!("supervised storage DVM requires the exclusive block-ring-msix policy");
    }
    let physical_storage = policy
        .physical_storage()
        .ok_or_else(|| anyhow!("supervised storage DVM requires device policy schema 4"))?
        .clone();
    let storage_bdf =
        validate_physical_storage_identity(&validated, sysfs_root, &physical_storage)?;
    if storage_bdf != binding.controller_bdf()
        || lease
            .original_drivers
            .get(&storage_bdf)
            .and_then(Option::as_deref)
            != Some(physical_storage.driver())
    {
        bail!("durable VFIO lease does not retain the signed physical storage controller");
    }
    let configured_aperture = fs::canonicalize(config.block_aperture)
        .context("canonicalize configured storage aperture")?;
    if configured_aperture != binding.aperture_path() {
        bail!("configured storage aperture does not match the durable handoff binding");
    }
    let header =
        crate::storage::inspect_storage_aperture(binding.aperture_path(), binding.generation())?;
    if !storage_epoch_identity_matches(&header, binding.epoch_identity_sha256()) {
        bail!("live storage aperture no longer matches the durable signed epoch identity");
    }
    if header.flags & DVM_BLOCK_FLAG_RUSTOS_READY == 0
        || header.flags & DVM_BLOCK_FLAG_DVM_READY != 0
    {
        bail!("RustOS has not exclusively admitted the clean storage transport epoch");
    }
    ensure_private_socket(config.block_doorbell)?;
    let (qemu, qemu_sha256) = verify_qemu(config.qemu)?;
    if qemu_sha256 != policy.qemu_sha256() {
        bail!("production QEMU digest does not match the signed storage policy");
    }
    verify_qemu_memlock_budget()?;
    probe_iommufd()?;
    let artifacts = verify_artifacts(&artifact_manifest)?;
    let contract = artifacts.control.clone();
    let secret = ControlSecret::random()?;
    let secret_path = store.write_secret(&lease.domain_id, &secret)?;
    let listener = HostControlListener::bind(lease.dvm_guest_cid, contract, secret)?;
    let runtime_dir = store.prepare_domain_dir(&lease.domain_id)?;
    let qmp_path = match prepare_qmp_socket(&runtime_dir) {
        Ok(path) => path,
        Err(error) => {
            return Err(error).context("prepare private storage-DVM QMP endpoint");
        }
    };

    let mut ops = SysfsVfioOps::new(sysfs_root);
    reset_vfio_group(lease, &mut ops)?;
    // Clear before installing so a termination request delivered right after
    // installation is not discarded.
    TERMINATE_REQUESTED.store(false, Ordering::Release);
    install_signal_handlers()?;
    let (mut child, mut launch_gate) = match spawn_storage_qemu_gated(
        &qemu,
        lease,
        &artifacts,
        &secret_path,
        config.block_doorbell,
        &runtime_dir,
        &qmp_path,
    ) {
        Ok(child) => child,
        Err(start_error) => {
            return Err(start_error).context("gated storage DVM spawn failed; recovery required");
        }
    };
    let run_result = (|| {
        let process_start_ticks = wait_for_process_start(child.id(), config.setup_timeout)?;
        let mut record = RuntimeRecord {
            state: RuntimeState::Starting,
            domain_id: lease.domain_id.clone(),
            dvm_guest_cid: lease.dvm_guest_cid,
            iommu_group: lease.iommu_group,
            pid: child.id(),
            process_start_ticks,
            boot_id: current_boot_id()?,
            launched_at_unix: current_unix_time()?,
            qemu_sha256,
            artifact_manifest_sha256: lease.dvm_artifact_manifest_sha256()?.to_owned(),
            device_policy_sha256: lease.device_policy_sha256()?.to_owned(),
            release_manifest_sha256: lease.release_manifest_sha256()?.to_owned(),
        };
        store.write_record(&record)?;
        launch_gate
            .write_all(&[1])
            .context("release durably recorded storage-DVM launch gate")?;
        drop(launch_gate);
        wait_for_storage_readiness(&listener, config.setup_timeout, &physical_storage, &binding)?;
        record.state = RuntimeState::Ready;
        store.write_record(&record)?;
        let status = monitor_storage_child(
            &mut child,
            &mut record,
            store,
            &listener,
            &physical_storage,
            &binding,
            &qmp_path,
        )?;
        require_successful_child_exit(status)
    })();
    ensure_stopped_before_recovery(&run_result, || stop_child(&mut child, &qmp_path))?;
    run_result.context("DVM quarantined; explicit recovery required")
}

// Never revoke a live guest's aperture or return its devices to the host.
// A failed stop leaves the durable record and lease available for recovery.
pub(super) fn ensure_stopped_before_recovery(
    run_result: &Result<ExitStatus>,
    stop: impl FnOnce() -> Result<StopResult>,
) -> Result<()> {
    if let Err(run_error) = run_result {
        stop().with_context(|| {
            format!("DVM supervision failed: {run_error:#}; stop failed, ownership and runtime records retained")
        })?;
    }
    Ok(())
}

pub(super) fn require_successful_child_exit(status: ExitStatus) -> Result<ExitStatus> {
    if !status.success() {
        bail!("supervised DVM exited unsuccessfully: {status}");
    }
    Ok(status)
}

// VFIO_GROUP_SET_CONTAINER takes exclusive ownership of the entire IOMMU
// group, including against iommufd users. Hold both descriptors through the
// reset; failing to claim is not evidence that another owner is quiescent.
pub(super) struct RecoveryGroupClaim {
    _group: fs::File,
    _container: fs::File,
}

pub(super) fn claim_recovery_group(group: u32) -> Result<RecoveryGroupClaim> {
    const VFIO_GET_API_VERSION: libc::c_ulong = 0x3b64;
    const VFIO_GROUP_SET_CONTAINER: libc::c_ulong = 0x3b68;
    let open = |path: &Path| -> Result<fs::File> {
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(path)?;
        let metadata = file.metadata()?;
        if !metadata.file_type().is_char_device() || metadata.uid() != 0 {
            bail!("unsafe VFIO recovery device {}", path.display());
        }
        Ok(file)
    };
    let container = open(Path::new("/dev/vfio/vfio"))?;
    if unsafe { libc::ioctl(container.as_raw_fd(), VFIO_GET_API_VERSION) } != 0 {
        bail!("VFIO recovery API unavailable");
    }
    let group_fd = open(&Path::new("/dev/vfio").join(group.to_string()))?;
    let container_fd = container.as_raw_fd();
    if unsafe {
        libc::ioctl(
            group_fd.as_raw_fd(),
            VFIO_GROUP_SET_CONTAINER,
            &container_fd,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error())
            .context("cannot exclusively claim VFIO recovery group");
    }
    Ok(RecoveryGroupClaim {
        _group: group_fd,
        _container: container,
    })
}

pub(super) fn pristine_prepared(lease: &VfioLeaseRecord, ops: &impl VfioOps) -> Result<()> {
    if lease.state != VfioLeaseState::Prepared || lease.storage_handoff().is_some() {
        bail!("prepared intent is not pristine");
    }
    for (bdf, driver) in &lease.original_drivers {
        if &ops.current_driver(bdf)? != driver
            || ops.current_driver_override(bdf)? != lease.original_driver_overrides[bdf]
        {
            bail!("prepared intent device identity or ownership changed for {bdf}");
        }
    }
    Ok(())
}

pub fn recover_domain(
    lease: &VfioLeaseRecord,
    sysfs_root: &Path,
    store: &RuntimeStore,
    validated: &ValidatedLease,
    phase: crate::quarantine::Phase,
    mark_reset: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let mut ops = SysfsVfioOps::new(sysfs_root);
    if phase == crate::quarantine::Phase::Reserved {
        return pristine_prepared(lease, &ops);
    }
    if lease.state == VfioLeaseState::Active {
        match store.load(&lease.domain_id) {
            Ok(record) => {
                if !record.matches(lease) {
                    bail!("DVM runtime record does not match durable VFIO lease");
                }
                if record.state != RuntimeState::Prelaunch && record.boot_id == current_boot_id()? {
                    let qmp_path = store.domain_dir(&lease.domain_id)?.join("qmp.sock");
                    terminate_recovered_process(record.pid, record.process_start_ticks, &qmp_path)?;
                }
                // A different boot only establishes that the old process is gone;
                // exclusive ownership and reset below establish device quiescence.
            }
            Err(error) if is_missing_runtime(&error) => {
                bail!("missing runtime process identity; independent recovery unsupported")
            }
            Err(error) => return Err(error),
        }
    }
    validate_reset_scope_assignment(validated, sysfs_root)?;
    match fs::symlink_metadata(sysfs_root.join("bus/pci/drivers/none")) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect PCI no-bind override"),
        Ok(_) => bail!("PCI driver named none defeats the no-bind recovery override"),
    }
    // The complete group must still be VFIO-bound. A partial bind, an
    // unsupported reset, or another owner remains quarantined.
    recover_reset_and_restore(
        lease,
        &mut ops,
        || claim_recovery_group(lease.iommu_group),
        || {
            if let Some(storage) = lease.storage_handoff() {
                crate::storage::revoke_storage_aperture(
                    storage.aperture_path(),
                    storage.generation(),
                )?;
            }
            Ok(())
        },
        mark_reset,
    )?;
    Ok(())
}

pub(super) fn recover_reset_and_restore<C>(
    lease: &VfioLeaseRecord,
    ops: &mut impl VfioOps,
    claim: impl FnOnce() -> Result<C>,
    revoke: impl FnOnce() -> Result<()>,
    mark_reset: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let claim = claim()?;
    require_complete_vfio_binding(lease, ops)?;
    let mut reset_record = lease.clone();
    reset_record.state = VfioLeaseState::Active;
    reset_vfio_group(&reset_record, ops)?;
    revoke()?;
    mark_reset()?;
    withdraw_vfio_access(lease, ops)?;
    drop(claim);
    let mut restore_record = lease.clone();
    restore_record.state = VfioLeaseState::Prepared;
    restore_vfio_lease(&restore_record, ops)
}

pub(super) fn require_complete_vfio_binding(lease: &VfioLeaseRecord, ops: &impl VfioOps) -> Result<()> {
    for bdf in lease.original_drivers.keys() {
        if ops.current_driver(bdf)?.as_deref() != Some("vfio-pci") {
            bail!(
                "recovery requires the entire group VFIO-bound; partial restoration at {bdf} is unsupported"
            );
        }
    }
    Ok(())
}

// A nonmatching override prevents automatic rebinding while the live VFIO
// claim is held through removal of every VFIO device. Linux releases the group
// claim when the last VFIO device is unregistered. Partial withdrawal is not
// replayable without independent ownership proof.
pub(super) fn withdraw_vfio_access(lease: &VfioLeaseRecord, ops: &mut impl VfioOps) -> Result<()> {
    require_complete_vfio_binding(lease, ops)?;
    for bdf in lease.original_drivers.keys() {
        ops.set_driver_override(bdf, "none")?;
        if ops.current_driver_override(bdf)? != "none" {
            bail!("failed to exclude automatic PCI rebinding for {bdf}");
        }
    }
    for bdf in lease.original_drivers.keys() {
        ops.unbind_driver(bdf, "vfio-pci")?;
        if ops.current_driver(bdf)?.is_some() {
            bail!("PCI function {bdf} remained bound after VFIO withdrawal");
        }
    }
    for bdf in lease.original_drivers.keys() {
        if ops.current_driver(bdf)?.is_some() || ops.current_driver_override(bdf)? != "none" {
            bail!("PCI function {bdf} changed ownership during VFIO withdrawal");
        }
    }
    Ok(())
}


use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use driver_domain_protocol::{
    DVM_BLOCK_FLAG_DVM_READY, DVM_BLOCK_FLAG_READ_ONLY, DVM_BLOCK_FLAG_RUSTOS_READY, DvmBlockHeader,
};
use rustos_driver_domain_host::{
    ControlContract, ControlSecret, DeviceClass, DeviceTransport, DriverDomainPolicy,
    DvmBlockEvidence, HostControlListener, PhysicalDisplayPolicy, SysfsVfioOps, ValidatedLease,
    VfioLeaseRecord, VfioLeaseState, VfioOps, reset_vfio_group, restore_vfio_lease,
    validate_host_display_assignment, validate_physical_display_assignment,
    validate_physical_display_identity, validate_physical_storage_assignment,
    validate_physical_storage_identity, validate_reset_scope_assignment,
    validate_vfio_bind_dma_quiescence,
};
use sha2::{Digest, Sha256};

const DVM_MANIFEST_SCHEMA: &str = "8";
const DVM_KERNEL: &str = "rustos-linux-dvm-x86_64.bzImage";
const DVM_ROOTFS: &str = "rustos-linux-dvm-x86_64.rootfs.cpio.xz";
const DVM_CONFIG: &str = "rustos-linux-dvm-x86_64.config";
const DVM_KERNEL_CONFIG: &str = "rustos-linux-dvm-x86_64.kernel.config";
const DVM_MODULE_SIGNING_CERT: &str = "rustos-linux-dvm-x86_64.module-signing.x509";
const DVM_SOURCES_LOCK: &str = "rustos-linux-dvm-x86_64.sources.lock";
const DVM_CONTROL_CONTRACT: &str = "rustos-linux-dvm-x86_64.control.env";
const ACPI_VFCT_HEADER_BYTES: usize = 0x4c;
const ACPI_VFCT_VBIOS_OFFSET: usize = 0x34;
const ACPI_VFCT_LIB1_OFFSET: usize = 0x38;
// AMD's VFCT_IMAGE_HEADER ends with two ULONG fields: Revision and
// ImageLength.  Keep the offsets explicit because treating Revision as the
// length can turn a valid firmware table into a one-byte image.
const ACPI_VFCT_IMAGE_HEADER_BYTES: usize = 28;
const ACPI_VFCT_IMAGE_REVISION_OFFSET: usize = 20;
const ACPI_VFCT_IMAGE_LENGTH_OFFSET: usize = 24;
const ACPI_VFCT_MAX_BYTES: u64 = 4 * 1024 * 1024;
const AMDGPU_GUEST_PCI_BUS: u32 = 0;
const AMDGPU_GUEST_PCI_DEVICE: u32 = 8;
const AMDGPU_GUEST_PCI_FUNCTION: u32 = 0;
const AMDGPU_QEMU_PCI_ADDRESS: &str = "08.0";
// The release initramfs expands to about 453 MiB. A 1 GiB guest leaves only a
// marginal half-RAM root tmpfs after kernel and device reservations and was
// observed to fail part-way through unpacking. Keep the physical supervisor
// aligned with the independently exercised xtask DVM profile.
const DVM_GUEST_MEMORY: &str = "2048M";
const DVM_REQUIRED_MEMLOCK_BYTES: libc::rlim_t = 4 * 1024 * 1024 * 1024;
// Must match RUSTOS_GUI_PIXEL_REGION_BYTES in the signed DVM exporter and the
// V3 three-slot atlas ABI. The former 32 MiB supervisor value could not hold
// the admitted 512 MiB source pool.
const DVM_PIXEL_BYTES: u64 = 512 * 1024 * 1024;
const DVM_PIXEL_PHYS: u64 = 0x1_0000_0000;
const GUEST_SHUTDOWN_GRACE: Duration = Duration::from_secs(10);
const TERMINATE_GRACE: Duration = Duration::from_secs(5);
const QMP_IO_TIMEOUT: Duration = Duration::from_secs(3);
const QMP_CONNECT_RETRY: Duration = Duration::from_millis(50);
const QMP_MAX_MESSAGE_BYTES: u64 = 64 * 1024;
const QMP_MAX_MESSAGES: usize = 32;
const QMP_CAPABILITIES_ID: &str = "rustos-capabilities";
const QMP_POWERDOWN_ID: &str = "rustos-powerdown";
const SUPERVISOR_TICK: Duration = Duration::from_millis(100);
const HEALTH_INTERVAL: Duration = Duration::from_secs(5);
const HEALTH_TIMEOUT: Duration = Duration::from_secs(3);
const IOMMU_MODE: &str = "iommufd-vfio-nonidentity";
const IOMMUFD_IOCTL_TYPE: libc::c_ulong = b';' as libc::c_ulong;
const IOMMUFD_CMD_DESTROY: libc::c_ulong = 0x80;
const IOMMUFD_CMD_IOAS_ALLOC: libc::c_ulong = 0x81;
const IOMMU_DESTROY: libc::c_ulong = (IOMMUFD_IOCTL_TYPE << 8) | IOMMUFD_CMD_DESTROY;
const IOMMU_IOAS_ALLOC: libc::c_ulong = (IOMMUFD_IOCTL_TYPE << 8) | IOMMUFD_CMD_IOAS_ALLOC;

#[repr(C)]
struct IommuIoasAlloc {
    size: u32,
    flags: u32,
    out_ioas_id: u32,
}

#[repr(C)]
struct IommuDestroy {
    size: u32,
    id: u32,
}

static TERMINATE_REQUESTED: AtomicBool = AtomicBool::new(false);
static PRIVATE_REPLACE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

mod host_checks;
mod process_qmp;
mod qemu;
mod state;
mod supervise;
mod vfct;

pub use host_checks::probe_iommufd;
pub(crate) use host_checks::{sha256_file, trusted_canonical_regular_file};
use host_checks::{
    dma_pinnable_filesystem_type, ensure_private_socket, ensure_trusted_directory,
    ensure_trusted_parent, manifest_value, parse_env, parse_manifest, parse_sha256,
    prepare_dma_pinnable_pixel_file, validate_domain_id, validate_signed_module_kernel_config,
    value, verify_sha256_file,
};
use process_qmp::{
    connect_private_qmp, install_signal_handlers, prepare_qmp_socket, process_start_ticks,
    qemu_option_path, qmp_server_argument, read_qmp_message, request_guest_powerdown,
    request_guest_powerdown_protocol, require_qmp_response, stop_child, terminate_process,
    terminate_recovered_process, wait_child_exit, wait_for_process_start, write_qmp_command,
    PidFd, StopKind, StopResult,
};
use qemu::{
    block_evidence_matches_aperture, memlock_budget_is_adequate, monitor_child,
    monitor_storage_child, spawn_qemu_gated, spawn_storage_qemu_gated,
    storage_epoch_identity_matches, validate_storage_probe, verify_qemu, verify_qemu_memlock_budget,
    wait_for_display_readiness, wait_for_storage_readiness, QemuLaunchInputs,
};
pub use state::{persist_activation, RuntimeRecord, RuntimeState, RuntimeStore};
use state::{
    current_boot_id, current_unix_time, is_missing_runtime, is_not_found, replace_private,
    sync_directory, valid_boot_id,
};
pub use vfct::{
    export_amdgpu_guest_vfct, export_amdgpu_vbios, AmdVbiosArtifact, AmdVfctArtifact,
};
use vfct::{
    amd_pci_identity, locate_amdgpu_vfct_image, prepare_amdgpu_vfct, read_le_u16, read_le_u32,
    read_pci_hex_u16, read_validated_amdgpu_vfct, validate_amdgpu_vfct_source, validate_atom_vbios,
    AmdPciIdentity, LocatedAmdVbios, ValidatedAmdVfct,
};
#[cfg(test)]
use vfct::extract_amdgpu_vfct_image;
pub use supervise::{
    recover_domain, supervise_domain, supervise_storage_domain, StorageSuperviseConfig,
    SuperviseConfig,
};
use supervise::{
    claim_recovery_group, ensure_stopped_before_recovery, pristine_prepared,
    recover_reset_and_restore, require_complete_vfio_binding, require_successful_child_exit,
    withdraw_vfio_access, RecoveryGroupClaim,
};

#[cfg(test)]
mod tests;

extern "C" fn request_termination(_signal: libc::c_int) {
    TERMINATE_REQUESTED.store(true, Ordering::Release);
}

#[derive(Debug)]
pub struct VerifiedArtifacts {
    pub kernel: PathBuf,
    pub rootfs: PathBuf,
    pub control_contract: PathBuf,
    pub control: ControlContract,
}

pub fn verify_artifacts(manifest: &Path) -> Result<VerifiedArtifacts> {
    let owner = unsafe { libc::geteuid() };
    let manifest = trusted_canonical_regular_file(manifest, owner)?;
    let source = fs::read_to_string(&manifest)
        .with_context(|| format!("read DVM artifact manifest {}", manifest.display()))?;
    let values = parse_manifest(&source, &manifest.display().to_string())?;
    const REQUIRED: [&str; 24] = [
        "schema",
        "id",
        "architecture",
        "boot",
        "data-plane",
        "control-plane",
        "control-protocol",
        "control-state",
        "control-transport",
        "control-authentication",
        "control-capabilities",
        "control-contract-sha256",
        "buildroot_version",
        "linux_version",
        "kernel_sha256",
        "rootfs_sha256",
        "config_sha256",
        "kernel-config-sha256",
        "nvidia-open-version",
        "nvidia-open-sha256",
        "nvidia-open-redistribute",
        "display-kernel-modules",
        "module-signing-enforced",
        "module-signing-cert-sha256",
    ];
    // sources_lock_sha256 is also mandatory but kept separate so the exact
    // schema count is explicit and accidental extra keys still fail closed.
    if values.len() != REQUIRED.len() + 1
        || values
            .keys()
            .any(|key| !REQUIRED.contains(&key.as_str()) && key.as_str() != "sources_lock_sha256")
        || manifest_value(&values, "schema")? != DVM_MANIFEST_SCHEMA
        || manifest_value(&values, "id")? != "rustos-linux-dvm-x86_64"
        || manifest_value(&values, "architecture")? != "x86_64"
        || manifest_value(&values, "boot")? != "linux-bzimage+cpio-xz"
        || manifest_value(&values, "data-plane")? != "hostd-input-ring-msix"
        || manifest_value(&values, "control-plane")? != "agent-v1-control"
        || manifest_value(&values, "control-protocol")? != "agent-v1"
        || manifest_value(&values, "control-state")? != "control"
        || manifest_value(&values, "control-transport")? != "kvm-vsock"
        || manifest_value(&values, "control-authentication")? != "dvm-agent-hmac-sha256-v1"
        || manifest_value(&values, "control-capabilities")?
            != "health,device-inventory,driver-inventory,display-evidence-v2,block-evidence-v1,input-stream"
        || manifest_value(&values, "buildroot_version")? != "2026.05"
        || manifest_value(&values, "linux_version")? != "6.12.94"
        || manifest_value(&values, "nvidia-open-version")? != "580.173.02"
        || manifest_value(&values, "nvidia-open-sha256")?
            != "8d8eb9001e05a9a8a663d3d5d304feb64ef2844ee185ccdfd952786820f46e1b"
        || manifest_value(&values, "nvidia-open-redistribute")? != "no"
        || manifest_value(&values, "display-kernel-modules")? != "i915,xe,amdgpu,nvidia-drm"
        || manifest_value(&values, "module-signing-enforced")? != "yes"
    {
        bail!("unsupported DVM artifact manifest {}", manifest.display());
    }
    for key in [
        "control-contract-sha256",
        "kernel_sha256",
        "rootfs_sha256",
        "config_sha256",
        "kernel-config-sha256",
        "sources_lock_sha256",
        "nvidia-open-sha256",
        "module-signing-cert-sha256",
    ] {
        parse_sha256(manifest_value(&values, key)?)?;
    }
    let directory = manifest
        .parent()
        .ok_or_else(|| anyhow!("DVM artifact manifest has no parent directory"))?;
    let kernel = trusted_canonical_regular_file(&directory.join(DVM_KERNEL), owner)?;
    let rootfs = trusted_canonical_regular_file(&directory.join(DVM_ROOTFS), owner)?;
    let module_signing_cert =
        trusted_canonical_regular_file(&directory.join(DVM_MODULE_SIGNING_CERT), owner)?;
    let buildroot_config = trusted_canonical_regular_file(&directory.join(DVM_CONFIG), owner)?;
    let kernel_config = trusted_canonical_regular_file(&directory.join(DVM_KERNEL_CONFIG), owner)?;
    let sources_lock = trusted_canonical_regular_file(&directory.join(DVM_SOURCES_LOCK), owner)?;
    let control_contract =
        trusted_canonical_regular_file(&directory.join(DVM_CONTROL_CONTRACT), owner)?;
    verify_sha256_file(&kernel, manifest_value(&values, "kernel_sha256")?)?;
    verify_sha256_file(&rootfs, manifest_value(&values, "rootfs_sha256")?)?;
    verify_sha256_file(
        &module_signing_cert,
        manifest_value(&values, "module-signing-cert-sha256")?,
    )?;
    verify_sha256_file(&buildroot_config, manifest_value(&values, "config_sha256")?)?;
    verify_sha256_file(
        &kernel_config,
        manifest_value(&values, "kernel-config-sha256")?,
    )?;
    validate_signed_module_kernel_config(&kernel_config)?;
    verify_sha256_file(
        &sources_lock,
        manifest_value(&values, "sources_lock_sha256")?,
    )?;
    verify_sha256_file(
        &control_contract,
        manifest_value(&values, "control-contract-sha256")?,
    )?;
    let control = ControlContract::from_env_file(&control_contract)?;
    if manifest_value(&values, "control-protocol")? != control.protocol
        || manifest_value(&values, "control-state")? != control.state
        || manifest_value(&values, "control-transport")? != control.transport
        || manifest_value(&values, "control-authentication")? != control.authentication
        || manifest_value(&values, "control-capabilities")? != control.capabilities.join(",")
        || manifest_value(&values, "control-plane")?
            != format!("{}-{}", control.protocol, control.state)
    {
        bail!(
            "DVM manifest and packaged control contract disagree in {}",
            manifest.display()
        );
    }
    Ok(VerifiedArtifacts {
        kernel,
        rootfs,
        control_contract,
        control,
    })
}


pub fn preflight_physical_runtime_inputs(
    lease: &ValidatedLease,
    sysfs_root: &Path,
    qemu: &Path,
    artifact_manifest: &Path,
    device_policy: &Path,
) -> Result<()> {
    let owner = unsafe { libc::geteuid() };
    let device_policy = trusted_canonical_regular_file(device_policy, owner)?;
    let policy = DriverDomainPolicy::from_env_file(&device_policy)?;
    policy.validate_for_lease(lease)?;
    match (policy.physical_display(), policy.physical_storage()) {
        (Some(physical_display), None) => {
            if policy.transport_for(DeviceClass::Display) != DeviceTransport::DisplayDmaBufKms
                || policy.transport_for(DeviceClass::Network) != DeviceTransport::Disabled
                || policy.transport_for(DeviceClass::Block) != DeviceTransport::Disabled
            {
                bail!(
                    "physical display runtime requires display-dmabuf-kms with network/block disabled"
                );
            }
            validate_host_display_assignment(lease, sysfs_root)?;
            validate_physical_display_assignment(lease, sysfs_root, physical_display)?;
            let display_bdf =
                validate_physical_display_identity(lease, sysfs_root, physical_display)?;
            if physical_display.driver() == "amdgpu" {
                validate_amdgpu_vfct_source(sysfs_root, &display_bdf)?;
            }
        }
        (None, Some(physical_storage)) => {
            if policy.transport_for(DeviceClass::Block) != DeviceTransport::BlockRingMsix
                || policy.transport_for(DeviceClass::Input) != DeviceTransport::Disabled
                || policy.transport_for(DeviceClass::Network) != DeviceTransport::Disabled
                || policy.transport_for(DeviceClass::Display) != DeviceTransport::Disabled
            {
                bail!("physical storage runtime requires block-ring-msix exclusively");
            }
            validate_physical_storage_assignment(lease, sysfs_root, physical_storage)?;
        }
        _ => bail!("physical runtime preflight requires exactly one physical device policy"),
    }
    validate_reset_scope_assignment(lease, sysfs_root)?;
    validate_vfio_bind_dma_quiescence(sysfs_root)?;
    let (_, qemu_sha256) = verify_qemu(qemu)?;
    if qemu_sha256 != policy.qemu_sha256() {
        bail!("physical runtime QEMU digest does not match the signed device policy");
    }
    verify_artifacts(artifact_manifest)?;
    verify_qemu_memlock_budget()?;
    probe_iommufd()?;
    Ok(())
}


pub fn exec_gated_wrapper() -> Result<()> {
    let mut args = std::env::args_os().skip(2);
    let fd: i32 = args
        .next()
        .ok_or_else(|| anyhow!("missing gate fd"))?
        .to_string_lossy()
        .parse()?;
    let program = args
        .next()
        .ok_or_else(|| anyhow!("missing gated program"))?;
    let mut byte = 0u8;
    loop {
        let n = unsafe { libc::read(fd, (&mut byte as *mut u8).cast(), 1) };
        if n == 1 && byte == 1 {
            break;
        }
        if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        bail!("gated launch not authorized");
    }
    unsafe {
        libc::close(fd);
    }
    Err(Command::new(program).args(args).exec().into())
}

// SPDX-License-Identifier: MIT
// Host device validation for Cloud Hypervisor, physical USB/GPU passthrough, and VFCT tables.
//
// - **Owner:** `xtask::kvm` owns host-side preflight validation of passthrough PCI devices, VFIO nodes, render nodes, and lab VFCT tables.
// - **Boundary:** Sysfs attributes, environment paths, and firmware VFCT bytes are untrusted inputs checked for ownership, permissions, and exact identity.
// - **Lifecycle:** Validated during `prepare_layout` before any VMM process is spawned; launch claim files prevent conflicting GPU launches.
// - **Concurrency:** Exclusive file creation guards concurrent physical GPU launch claims.
// - **Failure:** Symlinks, wrong ownership, checksum errors, or truncated firmware tables fail closed with `anyhow::Error`.
// - **Forbidden:** No panicking slice conversions on firmware bytes and no fallback to non-private VFCT files.
// - **Evidence:** `tools/xtask/src/kvm/tests.rs`.

struct CloudHypervisorBins {
    vmm: PathBuf,
    firmware: PathBuf,
    display_viewer: Option<PathBuf>,
    passt: Option<PathBuf>,
}

fn require_cloud_hypervisor(
    config: &Config,
    display: GuestDisplay,
    need_passt: bool,
) -> Result<CloudHypervisorBins> {
    if !config.cloud_hypervisor_bin.is_file() {
        bail!(
            "missing Cloud Hypervisor binary {}; run `tools/build-cloud-hypervisor.sh`",
            config.cloud_hypervisor_bin.display()
        );
    }
    if !config.cloud_hypervisor_firmware.is_file() {
        bail!(
            "missing Cloud Hypervisor firmware {}; run `tools/build-cloud-hypervisor.sh`",
            config.cloud_hypervisor_firmware.display()
        );
    }
    let display_viewer = if display == GuestDisplay::DvmGtk {
        if !config.cloud_hypervisor_display_bin.is_file() {
            bail!(
                "missing Cloud Hypervisor display viewer {}; run `tools/build-cloud-hypervisor.sh`",
                config.cloud_hypervisor_display_bin.display()
            );
        }
        Some(config.cloud_hypervisor_display_bin.clone())
    } else {
        None
    };
    let passt = if display != GuestDisplay::Physical && need_passt {
        if !config.kvm_passt_bin.is_file() {
            bail!(
                "missing DVM passt binary {}; run `tools/kvm-passt/build.sh`",
                config.kvm_passt_bin.display()
            );
        }
        Some(config.kvm_passt_bin.clone())
    } else {
        None
    };
    Ok(CloudHypervisorBins {
        vmm: config.cloud_hypervisor_bin.clone(),
        firmware: config.cloud_hypervisor_firmware.clone(),
        display_viewer,
        passt,
    })
}

/// Validate extra pre-bound vfio-pci devices (Wi-Fi, Ethernet, additional xHCI
/// USB controllers) assigned in bulk on bare-metal boots. Storage controllers
/// (`0x01*`) and PCI/host bridges (`0x06*`) are always refused so host OS drives
/// and the DVM block relay's exact controller count remain protected.
fn validate_extra_vfio_devices(options: &SmokeOptions) -> Result<()> {
    if options.vfio_devices.is_empty() {
        return Ok(());
    }
    let mut assigned = std::collections::BTreeSet::new();
    if let Some(bdf) = options.physical_gpu_bdf.as_deref() {
        assigned.insert(canonical_pci_bdf(bdf)?);
    }
    if let Some(bdf) = options.physical_usb_bdf.as_deref() {
        assigned.insert(canonical_pci_bdf(bdf)?);
    }
    let mut extras = Vec::with_capacity(options.vfio_devices.len());
    for raw in &options.vfio_devices {
        let bdf = canonical_pci_bdf(raw)?;
        assigned.insert(bdf.clone());
        extras.push(bdf);
    }
    require_direct_rw_character_device(Path::new("/dev/iommu"), "IOMMUFD")?;
    for bdf in &extras {
        let device = Path::new("/sys/bus/pci/devices").join(bdf);
        let class = fs::read_to_string(device.join("class"))
            .with_context(|| format!("cannot read PCI class of --vfio-device {bdf}"))?;
        let class = class.trim();
        if class.starts_with("0x01") || class.starts_with("0x06") {
            bail!(
                "--vfio-device refuses storage/bridge PCI class {class} at {bdf} to protect host disks and root topology"
            );
        }
        let driver = std::fs::canonicalize(device.join("driver")).with_context(|| {
            format!("--vfio-device {bdf} must be pre-bound to vfio-pci")
        })?;
        if driver.file_name() != Some(OsStr::new("vfio-pci")) {
            bail!(
                "--vfio-device {bdf} must be pre-bound to vfio-pci: driver={}",
                driver.display()
            );
        }
        let group = std::fs::canonicalize(device.join("iommu_group"))
            .with_context(|| format!("cannot resolve iommu_group for {bdf}"))?;
        for entry in std::fs::read_dir(group.join("devices"))? {
            let member = entry?.file_name().into_string().map_err(|_| {
                anyhow::anyhow!("non-UTF-8 PCI member in IOMMU group of {bdf}")
            })?;
            if !assigned.contains(&member) {
                bail!(
                    "--vfio-device {bdf} shares an IOMMU group with unassigned device {member}; assign the entire group or exclude it"
                );
            }
        }
        let vfio_cdev = vfio_device_cdev_path(&device)?;
        require_direct_rw_character_device(&vfio_cdev, "VFIO device cdev")?;
    }
    Ok(())
}

fn validate_wifi_config(path: &Path) -> Result<PathBuf> {
    let owner = std::fs::metadata("/proc/self")?.uid();
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("inspect --wifi-config {}", path.display()))?;
    if metadata.file_type().is_symlink()
        || !metadata.file_type().is_file()
        || metadata.uid() != owner
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.len() == 0
        || metadata.len() > 64 * 1024
    {
        bail!(
            "--wifi-config must be a non-empty owner-private (0600) regular file <= 64 KiB: {}",
            path.display()
        );
    }
    let canonical = std::fs::canonicalize(path)
        .with_context(|| format!("canonicalize --wifi-config {}", path.display()))?;
    let label = canonical.to_string_lossy();
    if label.contains([',', ':', '\n', '\r']) {
        bail!("--wifi-config path contains characters forbidden by fw_cfg");
    }
    Ok(canonical)
}

/// Lab-only: one already vfio-bound xHCI controller is assigned to the DVM so a
/// physical USB keyboard or pointer reaches its evdev stream. It has no sealed
/// device profile and never binds, unbinds, or resets the controller.
fn validate_physical_usb_inputs(options: &SmokeOptions) -> Result<()> {
    let bdf = canonical_pci_bdf(
        options
            .physical_usb_bdf
            .as_deref()
            .context("physical USB controller BDF is missing")?,
    )?;
    let device = Path::new("/sys/bus/pci/devices").join(&bdf);
    let class = fs::read_to_string(device.join("class"))
        .with_context(|| format!("cannot read the PCI class of {bdf}"))?;
    if class.trim() != "0x0c0330" {
        bail!(
            "--physical-usb requires an xHCI controller (PCI class 0x0c0330): {bdf} is class {}",
            class.trim()
        );
    }
    let driver = std::fs::canonicalize(device.join("driver"))
        .with_context(|| format!("physical USB controller {bdf} must be pre-bound to vfio-pci"))?;
    if driver.file_name() != Some(OsStr::new("vfio-pci")) {
        bail!(
            "physical USB controller {bdf} must be pre-bound to vfio-pci: driver={}",
            driver.display()
        );
    }
    let group = std::fs::canonicalize(device.join("iommu_group"))?;
    let mut members = std::fs::read_dir(group.join("devices"))?
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect::<Vec<_>>();
    members.sort();
    if members != [bdf.clone()] {
        bail!(
            "physical USB lab target must be the sole IOMMU-group member: {}",
            members.join(",")
        );
    }
    Ok(())
}

fn canonical_pci_bdf(value: &str) -> Result<String> {
    let (domain, rest) = value
        .split_once(':')
        .with_context(|| format!("invalid PCI BDF {value:?}"))?;
    let (bus, device_function) = rest
        .split_once(':')
        .with_context(|| format!("invalid PCI BDF {value:?}"))?;
    let (device, function) = device_function
        .split_once('.')
        .with_context(|| format!("invalid PCI BDF {value:?}"))?;
    let domain = u16::from_str_radix(domain, 16)
        .with_context(|| format!("invalid PCI domain in {value:?}"))?;
    let bus =
        u8::from_str_radix(bus, 16).with_context(|| format!("invalid PCI bus in {value:?}"))?;
    let device = u8::from_str_radix(device, 16)
        .with_context(|| format!("invalid PCI device in {value:?}"))?;
    let function = u8::from_str_radix(function, 16)
        .with_context(|| format!("invalid PCI function in {value:?}"))?;
    if device > 0x1f || function > 7 {
        bail!("PCI BDF is outside device/function bounds: {value}");
    }
    let canonical = format!("{domain:04x}:{bus:02x}:{device:02x}.{function:x}");
    if canonical != value {
        bail!("PCI BDF must be canonical lowercase {canonical}, got {value:?}");
    }
    Ok(canonical)
}

fn require_direct_rw_character_device(path: &Path, label: &str) -> Result<()> {
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("inspect {label} {}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_char_device() {
        bail!(
            "{label} must be a direct character device: {}",
            path.display()
        );
    }
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .with_context(|| format!("open {label} {} read/write", path.display()))?;
    Ok(())
}

fn vfio_device_cdev_path(device: &Path) -> Result<PathBuf> {
    let mut names = std::fs::read_dir(device.join("vfio-dev"))?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<std::io::Result<Vec<_>>>()?;
    names.sort();
    if names.len() != 1 {
        bail!(
            "physical AMD VFIO device must expose exactly one vfio-dev cdev, found {}",
            names.len()
        );
    }
    let name = names
        .pop()
        .and_then(|name| name.into_string().ok())
        .context("physical AMD vfio-dev name is not UTF-8")?;
    let id = name
        .strip_prefix("vfio")
        .context("physical AMD vfio-dev name lacks vfio prefix")?
        .parse::<u32>()
        .context("physical AMD vfio-dev name has a non-numeric ID")?;
    if name != format!("vfio{id}") {
        bail!("physical AMD vfio-dev name is not canonical: {name}");
    }
    Ok(Path::new("/dev/vfio/devices").join(name))
}

fn physical_memlock_soft_limit() -> Result<Option<u64>> {
    let limits = fs::read_to_string("/proc/self/limits")?;
    let line = limits
        .lines()
        .find(|line| line.starts_with("Max locked memory"))
        .context("/proc/self/limits has no Max locked memory row")?;
    let value = line
        .split_whitespace()
        .nth(3)
        .context("Max locked memory row has no soft limit")?;
    if value == "unlimited" {
        return Ok(None);
    }
    Ok(Some(
        value
            .parse()
            .context("parse Max locked memory soft limit")?,
    ))
}

fn validate_lab_amd_vfct(path: &Path, owner: u32) -> Result<PathBuf> {
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("inspect lab AMD VFCT {}", path.display()))?;
    if metadata.file_type().is_symlink()
        || !metadata.file_type().is_file()
        || metadata.uid() != owner
        || metadata.permissions().mode() & 0o077 != 0
    {
        bail!(
            "lab AMD VFCT must be an owner-private non-symlink file: {}",
            path.display()
        );
    }
    let canonical = std::fs::canonicalize(path)
        .with_context(|| format!("canonicalize lab AMD VFCT {}", path.display()))?;
    let label = canonical.to_string_lossy();
    if label.contains([',', '\n', '\r']) {
        bail!("lab AMD VFCT path is not representable as a QEMU property");
    }
    let table = fs::read(&canonical)?;
    if table.len() < ACPI_VFCT_HEADER_BYTES
        || table.len() > ACPI_VFCT_MAX_BYTES
        || table.get(0..4) != Some(b"VFCT")
    {
        bail!("lab AMD VFCT header or bounded size is invalid");
    }
    let field_u32 = |offset: usize| -> Result<u32> {
        let bytes = table
            .get(offset..offset + 4)
            .context("truncated lab AMD VFCT field")?;
        let array: [u8; 4] = bytes
            .try_into()
            .context("invalid lab AMD VFCT 32-bit field")?;
        Ok(u32::from_le_bytes(array))
    };
    let field_u16 = |offset: usize| -> Result<u16> {
        let bytes = table
            .get(offset..offset + 2)
            .context("truncated lab AMD VFCT identity")?;
        let array: [u8; 2] = bytes
            .try_into()
            .context("invalid lab AMD VFCT 16-bit field")?;
        Ok(u16::from_le_bytes(array))
    };
    let table_length = field_u32(4)? as usize;
    if table_length != table.len()
        || table.iter().fold(0_u8, |sum, byte| sum.wrapping_add(*byte)) != 0
    {
        bail!("lab AMD VFCT length or ACPI checksum is invalid");
    }
    let image_header = field_u32(ACPI_VFCT_VBIOS_OFFSET)? as usize;
    let image_start = image_header
        .checked_add(ACPI_VFCT_IMAGE_HEADER_BYTES)
        .context("lab AMD VFCT image offset overflow")?;
    if image_header < ACPI_VFCT_HEADER_BYTES || image_start > table.len() {
        bail!("lab AMD VFCT image header is out of bounds");
    }
    let image_length = field_u32(image_header + ACPI_VFCT_IMAGE_LENGTH_OFFSET)? as usize;
    let image_end = image_start
        .checked_add(image_length)
        .context("lab AMD VFCT image length overflow")?;
    if field_u32(image_header)? != 0
        || field_u32(image_header + 4)? != 8
        || field_u32(image_header + 8)? != 0
        || field_u16(image_header + 12)? != 0x1002
        || field_u16(image_header + 14)? != 0x1900
        || image_length < 0x4a
        || image_end > table.len()
        || table.get(image_start..image_start + 2) != Some(&[0x55, 0xaa])
    {
        bail!("lab AMD VFCT is not the exact relocated 1002:1900 guest 00:08.0 image");
    }
    let atom_header = usize::from(field_u16(image_start + 0x48)?);
    let atom = image_start
        .checked_add(atom_header)
        .and_then(|offset| offset.checked_add(4))
        .context("lab AMD VBIOS ATOM pointer overflow")?;
    if table
        .get(atom..atom + 4)
        .is_none_or(|magic| magic != b"ATOM" && magic != b"MOTA")
    {
        bail!("lab AMD VFCT VBIOS lacks an ATOM header");
    }
    Ok(canonical)
}

fn physical_gpu_profile(vendor: &str, device: &str) -> Option<PhysicalGpuProfile> {
    PHYSICAL_GPU_PROFILES
        .iter()
        .copied()
        .find(|profile| profile.vendor == vendor && profile.device == device)
}

fn selected_physical_gpu_profile(options: &SmokeOptions) -> Result<PhysicalGpuProfile> {
    let bdf = canonical_pci_bdf(
        options
            .physical_gpu_bdf
            .as_deref()
            .context("physical GPU BDF is missing")?,
    )?;
    let device = Path::new("/sys/bus/pci/devices").join(&bdf);
    let vendor = fs::read_to_string(device.join("vendor"))?;
    let device_id = fs::read_to_string(device.join("device"))?;
    physical_gpu_profile(vendor.trim(), device_id.trim()).with_context(|| {
        format!(
            "physical GPU {:04x}:{:04x} has no certified profile",
            u16::from_str_radix(vendor.trim().trim_start_matches("0x"), 16).unwrap_or(0),
            u16::from_str_radix(device_id.trim().trim_start_matches("0x"), 16).unwrap_or(0)
        )
    })
}

fn gpu_evidence_expectation(options: &SmokeOptions) -> Result<GpuEvidenceExpectation> {
    if options.physical_gpu_bdf.is_none() {
        return Ok(VIRTUAL_GPU_EVIDENCE);
    }
    let profile = selected_physical_gpu_profile(options)?;
    Ok(GpuEvidenceExpectation {
        drm_driver: profile.drm_driver,
        backend_class: profile.backend_class,
    })
}

fn claim_physical_gpu_launch(layout: &KvmLayout, options: &SmokeOptions) -> Result<()> {
    let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let boot_id = boot_id.trim();
    if boot_id.len() != 36
        || !boot_id
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
    {
        bail!("host boot ID is malformed; refusing physical GPU launch");
    }
    let bdf = canonical_pci_bdf(
        options
            .physical_gpu_bdf
            .as_deref()
            .context("physical GPU BDF is missing")?,
    )?;
    let profile = selected_physical_gpu_profile(options)?;
    claim_physical_gpu_launch_in(&layout.run_dir, boot_id, profile, &bdf)
}

fn claim_physical_gpu_launch_in(
    run_dir: &Path,
    boot_id: &str,
    profile: PhysicalGpuProfile,
    bdf: &str,
) -> Result<()> {
    let claim = run_dir.join(format!("physical-gpu-launch-{boot_id}"));
    match fs::create_dir(&claim) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            bail!(
                "physical GPU launch already attempted during host boot {boot_id}; reset methods are disabled, so cold-boot the host before another assignment"
            )
        }
        Err(error) => return Err(error).context("create physical GPU single-launch claim"),
    }
    fs::set_permissions(&claim, std::fs::Permissions::from_mode(0o700))?;
    let evidence = format!(
        "PHYSICAL_GPU_LAUNCH_CLAIM_SCHEMA=1\nBOOT_ID={boot_id}\nPROFILE={}\nBDF={bdf}\nRESET_RECOVERY=cold-boot-required\n",
        profile.id
    );
    let evidence_path = claim.join("claim.env");
    fs::write(&evidence_path, evidence)?;
    fs::set_permissions(&evidence_path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn validate_physical_gpu_inputs(options: &SmokeOptions) -> Result<()> {
    let bdf = canonical_pci_bdf(
        options
            .physical_gpu_bdf
            .as_deref()
            .context("physical GPU BDF is missing")?,
    )?;
    let profile = selected_physical_gpu_profile(options)?;
    let device = Path::new("/sys/bus/pci/devices").join(&bdf);
    let vendor = fs::read_to_string(device.join("vendor"))?;
    let device_id = fs::read_to_string(device.join("device"))?;
    let driver = std::fs::canonicalize(device.join("driver"))?;
    if driver.file_name() != Some(OsStr::new("vfio-pci")) {
        bail!(
            "physical GPU profile {} must be pre-bound to vfio-pci: vendor={} device={} driver={}",
            profile.id,
            vendor.trim(),
            device_id.trim(),
            driver.display()
        );
    }
    let group = std::fs::canonicalize(device.join("iommu_group"))?;
    let group_id = group
        .file_name()
        .and_then(OsStr::to_str)
        .context("physical GPU IOMMU group has no numeric name")?;
    group_id
        .parse::<u32>()
        .context("physical GPU IOMMU group name is not numeric")?;
    let mut members = std::fs::read_dir(group.join("devices"))?
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect::<Vec<_>>();
    members.sort();
    if members != [bdf.clone()] {
        bail!(
            "physical GPU lab target must be the sole IOMMU-group member: {}",
            members.join(",")
        );
    }
    let reset_methods = fs::read_to_string(device.join("reset_method"))?;
    if !reset_methods.trim().is_empty() {
        bail!(
            "physical GPU lab mode requires reset_method disabled so QEMU cannot bus-reset outside group: {}",
            reset_methods.trim()
        );
    }
    if fs::read_to_string("/sys/module/vfio_pci/parameters/disable_idle_d3")?.trim() != "Y" {
        bail!("physical GPU lab mode requires vfio-pci disable_idle_d3=Y");
    }
    let mut config = std::fs::OpenOptions::new()
        .read(true)
        .open(device.join("config"))?;
    config.seek(SeekFrom::Start(4))?;
    let mut command = [0_u8; 2];
    config.read_exact(&mut command)?;
    if u16::from_le_bytes(command) & 0x4 != 0 {
        bail!("physical GPU lab target still has PCI bus mastering enabled");
    }
    require_direct_rw_character_device(Path::new("/dev/iommu"), "IOMMUFD")?;
    let vfio_cdev = vfio_device_cdev_path(&device)?;
    require_direct_rw_character_device(&vfio_cdev, "VFIO device cdev")?;
    let soft_memlock = physical_memlock_soft_limit()?;
    if soft_memlock.is_some_and(|bytes| bytes < PHYSICAL_GPU_REQUIRED_MEMLOCK) {
        if options.dry_run {
            eprintln!(
                "xtask: physical GPU dry-run warning: inherited memlock is below 4 GiB; the real command will fail before QEMU"
            );
        } else {
            bail!(
                "physical GPU QEMU requires inherited memlock >= 4 GiB (observed {} bytes)",
                soft_memlock.unwrap_or(0)
            );
        }
    }
    let owner = std::fs::metadata("/proc/self")?.uid();
    match profile.firmware_kind {
        PhysicalGpuFirmwareKind::AmdVfct => {
            validate_lab_amd_vfct(
                options
                    .physical_gpu_firmware
                    .as_deref()
                    .context("AMD physical GPU profile requires a VFCT")?,
                owner,
            )?;
        }
    }
    let boot_vga = fs::read_to_string(device.join("boot_vga"))?;
    if !matches!(boot_vga.trim(), "0" | "1") {
        bail!("physical AMD boot_vga state is malformed");
    }
    eprintln!(
        "xtask: NON-COMMERCIAL physical GPU lab mode profile={} target={bdf} group={group_id} boot_vga={} binding/reset are operator-owned",
        profile.id,
        boot_vga.trim()
    );
    Ok(())
}

fn require_host_render_node() -> Result<PathBuf> {
    let mut amdgpu_nodes = Vec::new();
    for entry in std::fs::read_dir("/dev/dri").context("missing host DRM device directory")? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.starts_with("renderD") {
            continue;
        }
        let path = entry.path();
        let metadata = std::fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() || !metadata.file_type().is_char_device() {
            bail!(
                "{} must be a direct character-device render node",
                path.display()
            );
        }
        let sysfs = Path::new("/sys/class/drm").join(name).join("device");
        let vendor = std::fs::read_to_string(sysfs.join("vendor"))
            .with_context(|| format!("missing vendor identity for {}", path.display()))?;
        let driver = std::fs::canonicalize(sysfs.join("driver"))
            .with_context(|| format!("missing driver identity for {}", path.display()))?;
        if vendor.trim() == "0x1002" && driver.file_name() == Some(OsStr::new("amdgpu")) {
            amdgpu_nodes.push(path);
        }
    }
    amdgpu_nodes.sort();
    let render_node = match amdgpu_nodes.as_slice() {
        [render_node] => render_node.clone(),
        [] => bail!("KVM virgl requires exactly one AMDGPU render node; found none"),
        nodes => bail!(
            "KVM virgl requires exactly one AMDGPU render node; found {}",
            nodes
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(",")
        ),
    };
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&render_node)
        .with_context(|| {
            format!(
                "KVM virgl requires read/write access to {}",
                render_node.display()
            )
        })?;
    Ok(render_node)
}

fn mesa_dri_prime_for_render_node(render_node: &Path) -> Result<String> {
    let name = render_node
        .file_name()
        .and_then(OsStr::to_str)
        .filter(|name| name.starts_with("renderD"))
        .with_context(|| {
            format!(
                "validated host render node has an invalid name: {}",
                render_node.display()
            )
        })?;
    let device = std::fs::canonicalize(Path::new("/sys/class/drm").join(name).join("device"))
        .with_context(|| format!("resolve PCI identity for {}", render_node.display()))?;
    let bdf = device
        .file_name()
        .and_then(OsStr::to_str)
        .context("host render node sysfs target has no PCI BDF")?;
    mesa_dri_prime_for_pci_bdf(bdf)
}

fn mesa_dri_prime_for_pci_bdf(bdf: &str) -> Result<String> {
    let bdf = canonical_pci_bdf(bdf)?;
    Ok(format!(
        "pci-{}",
        bdf.chars()
            .map(|character| match character {
                ':' | '.' => '_',
                other => other,
            })
            .collect::<String>()
    ))
}


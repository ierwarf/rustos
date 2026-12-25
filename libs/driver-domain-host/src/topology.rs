//! Host IOMMU topology, reset-scope, and physical PCI device assignment validation.
//!
//! - **Owner:** `rustos-driver-domain-host` owns verifying whole-IOMMU-group ownership, reset scope, DMA quiescence, and physical display/storage identity.
//! - **Boundary:** Host sysfs PCI and IOMMU directories are treated as external inputs and checked strictly for completeness and format.
//! - **Lifecycle:** Read-only validation run during preflight and before VFIO bind/reset.
//! - **Concurrency:** Read-only sysfs inspection.
//! - **Failure:** Missing groups, shared reset scopes, or mismatched PCI IDs fail closed.
//! - **Forbidden:** No assigning a partial IOMMU group or a host-protected device.
//! - **Evidence:** `libs/driver-domain-host/src/tests.rs`.

use super::*;

/// Snapshot of host IOMMU ownership groups beneath a configurable sysfs root.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IommuTopology {
    groups: BTreeMap<u32, BTreeSet<String>>,
}

impl IommuTopology {
    pub fn discover(sysfs_root: &Path) -> Result<Self> {
        let root = sysfs_root.join("kernel/iommu_groups");
        let entries = fs::read_dir(&root)
            .with_context(|| format!("read host IOMMU groups {}", root.display()))?;
        let mut groups = BTreeMap::new();
        for entry in entries {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let group_name = entry.file_name();
            let group_name = group_name
                .to_str()
                .ok_or_else(|| anyhow!("non-UTF-8 IOMMU group name"))?;
            let group = group_name
                .parse::<u32>()
                .with_context(|| format!("invalid IOMMU group {group_name:?}"))?;
            let devices = fs::read_dir(entry.path().join("devices"))
                .with_context(|| format!("read host IOMMU group {group} devices"))?;
            let mut bdfs = BTreeSet::new();
            for device in devices {
                let bdf = device?.file_name();
                let bdf = bdf
                    .to_str()
                    .ok_or_else(|| anyhow!("non-UTF-8 PCI BDF in IOMMU group {group}"))?;
                validate_pci_bdf(bdf, "host IOMMU topology")?;
                if !bdfs.insert(bdf.to_owned()) {
                    bail!("duplicate PCI BDF {bdf} in IOMMU group {group}");
                }
            }
            if bdfs.is_empty() || groups.insert(group, bdfs).is_some() {
                bail!("invalid or duplicate host IOMMU group {group}");
            }
        }
        if groups.is_empty() {
            bail!("no host IOMMU groups found under {}", root.display());
        }
        Ok(Self { groups })
    }

    pub(super) fn groups_map(&self) -> &BTreeMap<u32, BTreeSet<String>> {
        &self.groups
    }

    pub fn groups(&self) -> impl Iterator<Item = (u32, &BTreeSet<String>)> {
        self.groups.iter().map(|(group, bdfs)| (*group, bdfs))
    }
}

/// Refuse a new VFIO assignment that would detach the L0 boot display or a
/// DRM device with a physically connected connector.  The launch plan's
/// `HOST_PROTECTED_PCI_BDFS` remains an operator-supplied deny-list, but it is
/// not authoritative evidence that a display is idle: that fact must be
/// derived from the same live sysfs snapshot used for assignment.
pub fn validate_host_display_assignment(lease: &ValidatedLease, sysfs_root: &Path) -> Result<()> {
    for bdf in &lease.pci_bdfs {
        let device = sysfs_root.join("bus/pci/devices").join(bdf);
        let metadata =
            fs::metadata(&device).with_context(|| format!("inspect host PCI function {bdf}"))?;
        if !metadata.is_dir() {
            bail!("host PCI function {bdf} is not a sysfs directory");
        }

        let boot_vga = device.join("boot_vga");
        match fs::read_to_string(&boot_vga) {
            Ok(value) => match value.trim() {
                "0" => {}
                "1" => bail!("refusing VFIO assignment of L0 boot display {bdf}"),
                other => bail!("invalid boot_vga value {other:?} for PCI function {bdf}"),
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("read boot_vga for PCI function {bdf}"));
            }
        }

        let drm = device.join("drm");
        let cards = match fs::read_dir(&drm) {
            Ok(cards) => cards,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("read DRM devices for PCI function {bdf}"));
            }
        };
        for card in cards {
            let card = card?;
            if !card.file_type()?.is_dir() {
                continue;
            }
            for connector in fs::read_dir(card.path())
                .with_context(|| format!("read DRM connectors for PCI function {bdf}"))?
            {
                let connector = connector?;
                let status = connector.path().join("status");
                let value = match fs::read_to_string(&status) {
                    Ok(value) => value,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(error) => {
                        return Err(error).with_context(|| {
                            format!("read DRM connector status for PCI function {bdf}")
                        });
                    }
                };
                match value.trim() {
                    "connected" => {
                        bail!(
                            "refusing VFIO assignment of L0 display {bdf} with connected DRM connector {}",
                            connector.file_name().to_string_lossy()
                        );
                    }
                    "disconnected" | "unknown" => {}
                    other => bail!("invalid DRM connector status {other:?} for PCI function {bdf}"),
                }
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ResetScope {
    Function,
    ParentBus,
}

/// Require every enabled reset method to have an impact scope fully contained
/// by the admitted lease. Function-local methods affect only their BDF. A
/// `bus`/`cxl_bus` fallback is accepted only when every function on that PCI
/// bus belongs to the same complete lease.
pub fn validate_reset_scope_assignment(lease: &ValidatedLease, sysfs_root: &Path) -> Result<()> {
    let assigned = lease.pci_bdfs.iter().cloned().collect::<BTreeSet<_>>();
    for bdf in &lease.pci_bdfs {
        let reset_method = sysfs_root
            .join("bus/pci/devices")
            .join(bdf)
            .join("reset_method");
        let methods = fs::read_to_string(&reset_method)
            .with_context(|| format!("read PCI reset methods for {bdf}"))?;
        let scope = match parse_reset_scope(bdf, &methods)? {
            ResetScope::Function => BTreeSet::from([bdf.clone()]),
            ResetScope::ParentBus => discover_parent_bus_reset_scope(sysfs_root, bdf)?,
        };
        validate_reset_scope_members(bdf, &scope, &assigned)?;
    }
    Ok(())
}

/// VFIO PCI latches `disable_idle_d3` when a device binds. Requiring it before
/// binding prevents the idle D3 transition from restoring a stale PCI command
/// register (including bus mastering) while the device is still in its host
/// identity domain. `acquire_vfio_lease` still clears and verifies the bit as
/// defense in depth.
pub fn validate_vfio_bind_dma_quiescence(sysfs_root: &Path) -> Result<()> {
    let path = sysfs_root.join("module/vfio_pci/parameters/disable_idle_d3");
    let value = fs::read_to_string(&path).context("read vfio-pci disable_idle_d3 parameter")?;
    if value.trim() != "Y" {
        bail!("vfio-pci disable_idle_d3 must be Y before physical VFIO binding");
    }
    Ok(())
}

pub(super) fn parse_reset_scope(bdf: &str, methods: &str) -> Result<ResetScope> {
    let methods = methods.split_ascii_whitespace().collect::<Vec<_>>();
    if methods.is_empty() {
        bail!("PCI function {bdf} has no enabled reset method");
    }
    let mut scope = ResetScope::Function;
    for method in methods {
        match method {
            "device_specific" | "acpi" | "flr" | "af_flr" | "pm" => {}
            "bus" | "cxl_bus" => scope = ResetScope::ParentBus,
            _ => bail!("PCI function {bdf} exposes unknown reset method {method:?}"),
        }
    }
    Ok(scope)
}

pub(super) fn discover_parent_bus_reset_scope(sysfs_root: &Path, bdf: &str) -> Result<BTreeSet<String>> {
    validate_pci_bdf(bdf, "PCI reset-scope query")?;
    let bus_prefix = &bdf[..8];
    let devices = sysfs_root.join("bus/pci/devices");
    let mut scope = BTreeSet::new();
    for entry in fs::read_dir(&devices)
        .with_context(|| format!("read PCI devices for reset scope of {bdf}"))?
    {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| anyhow!("non-UTF-8 PCI device name in reset scope of {bdf}"))?;
        if name.starts_with(bus_prefix) {
            validate_pci_bdf(&name, "PCI reset-scope member")?;
            scope.insert(name);
        }
    }
    if !scope.contains(bdf) {
        bail!("PCI reset scope for {bdf} does not contain the function itself");
    }
    Ok(scope)
}

pub(super) fn validate_reset_scope_members(
    bdf: &str,
    scope: &BTreeSet<String>,
    assigned: &BTreeSet<String>,
) -> Result<()> {
    let outside = scope.difference(assigned).cloned().collect::<Vec<_>>();
    if !outside.is_empty() {
        bail!(
            "PCI reset scope for {bdf} escapes the admitted lease through {}",
            outside.join(",")
        );
    }
    Ok(())
}

/// Bind the physical display release to one exact AMDGPU identity before any
/// VFIO mutation.  The complete group may contain an AMD audio function, but
/// a second display function or a network/storage function is out of scope and
/// therefore rejected rather than inheriting display-DVM authority.
pub fn validate_physical_display_assignment(
    lease: &ValidatedLease,
    sysfs_root: &Path,
    policy: &PhysicalDisplayPolicy,
) -> Result<()> {
    let bdf = validate_physical_display_identity(lease, sysfs_root, policy)?;
    let device = sysfs_root.join("bus/pci/devices").join(&bdf);
    let driver_path = fs::canonicalize(device.join("driver"))
        .with_context(|| format!("resolve current driver for physical display {bdf}"))?;
    let driver = driver_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow!("invalid current driver for physical display {bdf}"))?;
    if driver != policy.driver() {
        bail!(
            "physical display {bdf} is bound to {driver:?}, expected {:?}",
            policy.driver()
        );
    }
    Ok(())
}

/// Recheck the signed PCI identity even after the function is bound to
/// `vfio-pci`.  This closes same-BDF device replacement between acquire and
/// supervise without requiring the original host driver to remain bound.
pub fn validate_physical_display_identity(
    lease: &ValidatedLease,
    sysfs_root: &Path,
    policy: &PhysicalDisplayPolicy,
) -> Result<String> {
    let mut display_bdf = None;
    for bdf in &lease.pci_bdfs {
        let device = sysfs_root.join("bus/pci/devices").join(bdf);
        let vendor = read_sysfs_pci_hex(&device.join("vendor"), 0xffff, "vendor", bdf)? as u16;
        let device_id = read_sysfs_pci_hex(&device.join("device"), 0xffff, "device", bdf)? as u16;
        let class = read_sysfs_pci_hex(&device.join("class"), 0xff_ffff, "class", bdf)?;
        let base_class = class >> 16;
        if matches!(base_class, 0x01 | 0x02) {
            bail!(
                "physical display IOMMU group contains excluded storage/network function {bdf} class={class:06x}"
            );
        }
        if base_class != 0x03 {
            if vendor != policy.pci_vendor() || class >> 8 != 0x0403 {
                bail!(
                    "physical display IOMMU group contains unsupported companion function {bdf} vendor={vendor:04x} class={class:06x}"
                );
            }
            continue;
        }
        if display_bdf.replace(bdf.as_str()).is_some() {
            bail!("physical display IOMMU group contains more than one display function");
        }
        if vendor != policy.pci_vendor() || device_id != policy.pci_device() {
            bail!(
                "physical display {bdf} identity {vendor:04x}:{device_id:04x} does not match signed policy {:04x}:{:04x}",
                policy.pci_vendor(),
                policy.pci_device()
            );
        }
    }
    display_bdf.map(str::to_owned).ok_or_else(|| {
        anyhow!("physical display IOMMU group contains no display-class PCI function")
    })
}

/// Bind a storage-only DVM to exactly one signed controller function.  A
/// companion function would inherit direct DMA authority over the same
/// IOMMUFD domain, so schema 4 deliberately rejects it instead of treating the
/// complete group as an implicit storage allow-list.
pub fn validate_physical_storage_assignment(
    lease: &ValidatedLease,
    sysfs_root: &Path,
    policy: &PhysicalStoragePolicy,
) -> Result<String> {
    let bdf = validate_physical_storage_identity(lease, sysfs_root, policy)?;
    let driver_path =
        fs::canonicalize(sysfs_root.join("bus/pci/devices").join(&bdf).join("driver"))
            .with_context(|| {
                format!("resolve current driver for physical storage controller {bdf}")
            })?;
    let driver = driver_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow!("invalid current driver for physical storage controller {bdf}"))?;
    if driver != policy.driver() {
        bail!(
            "physical storage controller {bdf} is bound to {driver:?}, expected {:?}",
            policy.driver()
        );
    }
    Ok(bdf)
}

/// Recheck immutable PCI identity after vfio-pci binding and before every DVM
/// launch.  The class/prog-if match prevents an AHCI or NVMe policy from
/// admitting a different storage programming interface with the same IDs.
pub fn validate_physical_storage_identity(
    lease: &ValidatedLease,
    sysfs_root: &Path,
    policy: &PhysicalStoragePolicy,
) -> Result<String> {
    let [bdf] = lease.pci_bdfs.as_slice() else {
        bail!("physical storage IOMMU group must contain exactly one PCI function");
    };
    let device = sysfs_root.join("bus/pci/devices").join(bdf);
    let vendor = read_sysfs_pci_hex(&device.join("vendor"), 0xffff, "vendor", bdf)? as u16;
    let device_id = read_sysfs_pci_hex(&device.join("device"), 0xffff, "device", bdf)? as u16;
    let class = read_sysfs_pci_hex(&device.join("class"), 0xff_ffff, "class", bdf)?;
    let expected_class = match policy.driver() {
        "nvme" => 0x010802,
        "ahci" => 0x010601,
        _ => bail!("unsupported signed physical storage driver"),
    };
    if vendor != policy.pci_vendor() || device_id != policy.pci_device() || class != expected_class {
        bail!(
            "physical storage controller {bdf} identity {vendor:04x}:{device_id:04x} class={class:06x} does not match signed policy {:04x}:{:04x} class={expected_class:06x}",
            policy.pci_vendor(),
            policy.pci_device()
        );
    }
    Ok(bdf.clone())
}

pub(super) fn read_sysfs_pci_hex(path: &Path, maximum: u32, field: &str, bdf: &str) -> Result<u32> {
    let source = fs::read_to_string(path)
        .with_context(|| format!("read PCI {field} for physical device assignment {bdf}"))?;
    let value = source
        .trim()
        .strip_prefix("0x")
        .ok_or_else(|| anyhow!("PCI {field} for {bdf} is missing 0x prefix"))?;
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("invalid PCI {field} for {bdf}");
    }
    let parsed =
        u32::from_str_radix(value, 16).with_context(|| format!("invalid PCI {field} for {bdf}"))?;
    if parsed > maximum {
        bail!("out-of-range PCI {field} for {bdf}");
    }
    Ok(parsed)
}


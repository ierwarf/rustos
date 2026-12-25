//! Host VFIO sysfs operations, reset/acquire/restore/rollback, and private file helpers.
//!
//! - **Owner:** `rustos-driver-domain-host` owns host sysfs driver unbind/override/bind/reset transactions.
//! - **Boundary:** Sysfs paths and device state are validated before and after each mutation.
//! - **Lifecycle:** Inspects preflight state, acquires full group, resets before reuse, rolls back on partial failure, and restores original drivers.
//! - **Concurrency:** Serialized by caller-held recovery/group locks; private file writes sync before rename.
//! - **Failure:** Partial rollback reports every failure and retains recovery lease data.
//! - **Forbidden:** No resetting outside validated scope and no silent rollback failures.
//! - **Evidence:** `libs/driver-domain-host/src/tests.rs`.

use super::*;


pub trait VfioOps {
    fn vfio_driver_present(&self) -> Result<bool>;
    fn vfio_idle_d3_disabled(&self) -> Result<bool>;
    fn current_driver(&self, bdf: &str) -> Result<Option<String>>;
    /// Returns an empty string when sysfs reports no driver override.
    fn current_driver_override(&self, bdf: &str) -> Result<String>;
    fn set_driver_override(&mut self, bdf: &str, driver: &str) -> Result<()>;
    fn clear_driver_override(&mut self, bdf: &str) -> Result<()>;
    fn unbind_driver(&mut self, bdf: &str, driver: &str) -> Result<()>;
    fn bind_driver(&mut self, bdf: &str, driver: &str) -> Result<()>;
    fn reset_methods(&self, bdf: &str) -> Result<String>;
    fn reset_scope_bdfs(&self, bdf: &str) -> Result<BTreeSet<String>>;
    fn bus_master_enabled(&self, bdf: &str) -> Result<bool>;
    fn disable_bus_master(&mut self, bdf: &str) -> Result<()>;
    /// Reset one function after it is VFIO-bound and before assignment, and
    /// again after the guest has stopped but before the original driver is
    /// restored. Absence of the reset attribute is a failed commercial gate.
    fn reset_device(&mut self, bdf: &str) -> Result<()>;
}

/// Real L0 sysfs implementation. Constructing this object is read-only;
/// mutations occur only through `acquire_vfio_lease`/`restore_vfio_lease`.
#[derive(Clone, Debug)]
pub struct SysfsVfioOps {
    sysfs_root: std::path::PathBuf,
}

impl SysfsVfioOps {
    pub fn new(sysfs_root: impl Into<std::path::PathBuf>) -> Self {
        Self {
            sysfs_root: sysfs_root.into(),
        }
    }

    fn device_path(&self, bdf: &str) -> std::path::PathBuf {
        self.sysfs_root.join("bus/pci/devices").join(bdf)
    }

    fn driver_path(&self, driver: &str) -> std::path::PathBuf {
        self.sysfs_root.join("bus/pci/drivers").join(driver)
    }

    fn write_device_attr(&self, bdf: &str, attribute: &str, value: &str) -> Result<()> {
        fs::write(self.device_path(bdf).join(attribute), value)
            .with_context(|| format!("write PCI {bdf} {attribute}"))
    }

    fn write_driver_attr(&self, driver: &str, attribute: &str, bdf: &str) -> Result<()> {
        validate_driver_name(driver, "sysfs driver")?;
        fs::write(self.driver_path(driver).join(attribute), format!("{bdf}\n"))
            .with_context(|| format!("write PCI driver {driver} {attribute} for {bdf}"))
    }

    fn open_pci_config(&self, bdf: &str, write: bool) -> Result<fs::File> {
        validate_pci_bdf(bdf, "PCI config access")?;
        fs::OpenOptions::new()
            .read(true)
            .write(write)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(self.device_path(bdf).join("config"))
            .with_context(|| format!("open PCI config for {bdf}"))
    }

    fn read_pci_command(&self, bdf: &str) -> Result<u16> {
        let config = self.open_pci_config(bdf, false)?;
        let mut bytes = [0_u8; 2];
        config
            .read_exact_at(&mut bytes, 4)
            .with_context(|| format!("read PCI command register for {bdf}"))?;
        Ok(u16::from_le_bytes(bytes))
    }
}

impl VfioOps for SysfsVfioOps {
    fn vfio_driver_present(&self) -> Result<bool> {
        Ok(self.driver_path("vfio-pci").is_dir())
    }

    fn vfio_idle_d3_disabled(&self) -> Result<bool> {
        let value = fs::read_to_string(
            self.sysfs_root
                .join("module/vfio_pci/parameters/disable_idle_d3"),
        )
        .context("read vfio-pci disable_idle_d3 parameter")?;
        Ok(value.trim() == "Y")
    }

    fn current_driver(&self, bdf: &str) -> Result<Option<String>> {
        validate_pci_bdf(bdf, "sysfs query")?;
        match fs::read_link(self.device_path(bdf).join("driver")) {
            Ok(path) => {
                let driver = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .ok_or_else(|| anyhow!("invalid PCI driver symlink for {bdf}"))?;
                validate_driver_name(driver, "sysfs query")?;
                Ok(Some(driver.to_owned()))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error).with_context(|| format!("read PCI driver for {bdf}")),
        }
    }

    fn current_driver_override(&self, bdf: &str) -> Result<String> {
        validate_pci_bdf(bdf, "sysfs query")?;
        let value = fs::read_to_string(self.device_path(bdf).join("driver_override"))
            .with_context(|| format!("read PCI driver_override for {bdf}"))?;
        let value = value.trim_end_matches(['\r', '\n']);
        if value == "(null)" {
            return Ok(String::new());
        }
        validate_driver_name(value, "sysfs driver_override")?;
        Ok(value.to_owned())
    }

    fn set_driver_override(&mut self, bdf: &str, driver: &str) -> Result<()> {
        validate_driver_name(driver, "driver override")?;
        self.write_device_attr(bdf, "driver_override", &format!("{driver}\n"))
    }

    fn clear_driver_override(&mut self, bdf: &str) -> Result<()> {
        self.write_device_attr(bdf, "driver_override", "\n")
    }

    fn unbind_driver(&mut self, bdf: &str, driver: &str) -> Result<()> {
        self.write_driver_attr(driver, "unbind", bdf)
    }

    fn bind_driver(&mut self, bdf: &str, driver: &str) -> Result<()> {
        self.write_driver_attr(driver, "bind", bdf)
    }

    fn reset_methods(&self, bdf: &str) -> Result<String> {
        validate_pci_bdf(bdf, "VFIO reset-method query")?;
        fs::read_to_string(self.device_path(bdf).join("reset_method"))
            .with_context(|| format!("read PCI reset methods for {bdf}"))
    }

    fn reset_scope_bdfs(&self, bdf: &str) -> Result<BTreeSet<String>> {
        match parse_reset_scope(bdf, &self.reset_methods(bdf)?)? {
            ResetScope::Function => Ok(BTreeSet::from([bdf.to_owned()])),
            ResetScope::ParentBus => discover_parent_bus_reset_scope(&self.sysfs_root, bdf),
        }
    }

    fn bus_master_enabled(&self, bdf: &str) -> Result<bool> {
        Ok(self.read_pci_command(bdf)? & 0x0004 != 0)
    }

    fn disable_bus_master(&mut self, bdf: &str) -> Result<()> {
        let config = self.open_pci_config(bdf, true)?;
        let mut bytes = [0_u8; 2];
        config
            .read_exact_at(&mut bytes, 4)
            .with_context(|| format!("read PCI command register for {bdf}"))?;
        let command = u16::from_le_bytes(bytes) & !0x0004;
        config
            .write_all_at(&command.to_le_bytes(), 4)
            .with_context(|| format!("clear PCI bus mastering for {bdf}"))?;
        if self.bus_master_enabled(bdf)? {
            bail!("PCI bus mastering remained enabled for {bdf}");
        }
        Ok(())
    }

    fn reset_device(&mut self, bdf: &str) -> Result<()> {
        validate_pci_bdf(bdf, "VFIO reset")?;
        parse_reset_scope(bdf, &self.reset_methods(bdf)?)?;
        let reset = self.device_path(bdf).join("reset");
        let metadata = fs::symlink_metadata(&reset)
            .with_context(|| format!("inspect PCI reset attribute for {bdf}"))?;
        if !metadata.file_type().is_file() {
            bail!("PCI reset attribute for {bdf} is not a regular sysfs file");
        }
        fs::write(&reset, b"1\n").with_context(|| format!("reset PCI device {bdf}"))
    }
}

pub(super) fn validate_vfio_reset_scope(
    bdf: &str,
    assigned: &BTreeSet<String>,
    ops: &impl VfioOps,
) -> Result<()> {
    let expected = parse_reset_scope(bdf, &ops.reset_methods(bdf)?)?;
    let scope = ops.reset_scope_bdfs(bdf)?;
    if !scope.contains(bdf) {
        bail!("PCI reset scope for {bdf} does not contain the function itself");
    }
    if expected == ResetScope::Function && scope != BTreeSet::from([bdf.to_owned()]) {
        bail!("function-local PCI reset scope for {bdf} contains another function");
    }
    validate_reset_scope_members(bdf, &scope, assigned)
}

/// Reset every function in deterministic order. A partial reset never grants
/// launch authority: callers must restore the complete durable lease instead.
pub fn reset_vfio_group(record: &VfioLeaseRecord, ops: &mut impl VfioOps) -> Result<()> {
    if record.state != VfioLeaseState::Active {
        bail!("VFIO group reset requires an active durable lease");
    }
    let assigned = record
        .original_drivers
        .keys()
        .cloned()
        .collect::<BTreeSet<_>>();
    let mut failures = Vec::new();
    for bdf in record.original_drivers.keys() {
        let result = (|| {
            if ops.current_driver(bdf)?.as_deref() != Some("vfio-pci") {
                bail!("PCI device {bdf} is not VFIO-bound at reset");
            }
            validate_vfio_reset_scope(bdf, &assigned, ops)?;
            ops.disable_bus_master(bdf)?;
            if ops.bus_master_enabled(bdf)? {
                bail!("PCI bus mastering remained enabled before reset for {bdf}");
            }
            ops.reset_device(bdf)?;
            ops.disable_bus_master(bdf)?;
            if ops.bus_master_enabled(bdf)? {
                bail!("PCI bus mastering resumed after reset for {bdf}");
            }
            Ok(())
        })();
        if let Err(error) = result {
            failures.push(format!("{bdf}: {error:#}"));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        bail!("VFIO group reset incomplete: {}", failures.join("; "))
    }
}

pub fn inspect_vfio_lease(
    lease: &ValidatedLease,
    ops: &impl VfioOps,
    release_binding: VfioReleaseBinding,
) -> Result<VfioLeaseRecord> {
    inspect_vfio_lease_inner(lease, ops, Some(release_binding))
}

/// Read-only driver snapshot for an `acquire` dry run. The returned record is
/// intentionally ineligible for `create_prepared` or `acquire_vfio_lease`.
pub fn inspect_vfio_lease_preflight(
    lease: &ValidatedLease,
    ops: &impl VfioOps,
) -> Result<VfioLeaseRecord> {
    inspect_vfio_lease_inner(lease, ops, None)
}

pub(super) fn inspect_vfio_lease_inner(
    lease: &ValidatedLease,
    ops: &impl VfioOps,
    release_binding: Option<VfioReleaseBinding>,
) -> Result<VfioLeaseRecord> {
    if !ops.vfio_idle_d3_disabled()? {
        bail!("vfio-pci disable_idle_d3 must be Y before VFIO lease inspection");
    }
    let assigned = lease.pci_bdfs.iter().cloned().collect::<BTreeSet<_>>();
    let mut original_drivers = BTreeMap::new();
    let mut original_driver_overrides = BTreeMap::new();
    for bdf in &lease.pci_bdfs {
        validate_vfio_reset_scope(bdf, &assigned, ops)?;
        let driver = ops.current_driver(bdf)?;
        if driver.as_deref() == Some("vfio-pci") {
            bail!("refusing to adopt already-VFIO-bound PCI device {bdf} without a durable lease");
        }
        original_drivers.insert(bdf.clone(), driver);
        original_driver_overrides.insert(bdf.clone(), ops.current_driver_override(bdf)?);
    }
    VfioLeaseRecord::from_validated_lease(
        lease,
        original_drivers,
        original_driver_overrides,
        release_binding,
    )
}

/// Acquire the complete validated IOMMU group. On every failure this function
/// attempts a reverse-order rollback to the record's original host drivers.
pub fn acquire_vfio_lease(
    record: &VfioLeaseRecord,
    ops: &mut impl VfioOps,
    now_unix: u64,
) -> Result<()> {
    if record.state != VfioLeaseState::Prepared {
        bail!("VFIO acquire requires a prepared lease");
    }
    record
        .release_binding
        .as_ref()
        .ok_or_else(|| anyhow!("VFIO acquire requires signed release authorization evidence"))?
        .validate_at(now_unix)?;
    if !ops.vfio_driver_present()? {
        bail!("vfio-pci is not loaded on L0");
    }
    if !ops.vfio_idle_d3_disabled()? {
        bail!("vfio-pci disable_idle_d3 changed before VFIO acquire");
    }
    let assigned = record
        .original_drivers
        .keys()
        .cloned()
        .collect::<BTreeSet<_>>();
    let mut touched = Vec::new();
    for (bdf, original_driver) in &record.original_drivers {
        validate_vfio_reset_scope(bdf, &assigned, ops)?;
        let current = ops.current_driver(bdf)?;
        if current.as_deref() != original_driver.as_deref() {
            let rollback = rollback_vfio_lease(record, ops, &touched);
            return match rollback {
                Ok(()) => Err(anyhow!("PCI driver changed before VFIO acquire for {bdf}")),
                Err(rollback_error) => Err(anyhow!(
                    "PCI driver changed before VFIO acquire for {bdf}; rollback failed: {rollback_error:#}"
                )),
            };
        }
        touched.push(bdf.as_str());
        let result = (|| {
            ops.set_driver_override(bdf, "vfio-pci")?;
            if let Some(driver) = original_driver {
                ops.unbind_driver(bdf, driver)?;
            }
            ops.bind_driver(bdf, "vfio-pci")?;
            if ops.current_driver(bdf)?.as_deref() != Some("vfio-pci") {
                bail!("vfio-pci did not bind {bdf}");
            }
            ops.disable_bus_master(bdf)?;
            if ops.bus_master_enabled(bdf)? {
                bail!("PCI bus mastering remained enabled after VFIO bind for {bdf}");
            }
            Ok(())
        })();
        if let Err(error) = result {
            let rollback = rollback_vfio_lease(record, ops, &touched);
            return match rollback {
                Ok(()) => Err(error),
                Err(rollback_error) => Err(anyhow!(
                    "VFIO acquire failed: {error:#}; rollback failed: {rollback_error:#}"
                )),
            };
        }
    }
    Ok(())
}

/// Restore every device from either a prepared or active durable lease.
pub fn restore_vfio_lease(record: &VfioLeaseRecord, ops: &mut impl VfioOps) -> Result<()> {
    if record.state == VfioLeaseState::Active {
        // Never hand a device that may retain guest-programmed queues back to
        // a host driver. If reset fails, leave it quarantined on vfio-pci and
        // retain the durable lease for explicit recovery.
        reset_vfio_group(record, ops)?;
    }
    let bdfs = record
        .original_drivers
        .keys()
        .map(String::as_str)
        .collect::<Vec<_>>();
    rollback_vfio_lease(record, ops, &bdfs)
}

pub(super) fn rollback_vfio_lease(
    record: &VfioLeaseRecord,
    ops: &mut impl VfioOps,
    touched: &[&str],
) -> Result<()> {
    let mut failures = Vec::new();
    for bdf in touched.iter().rev() {
        let original_driver = record
            .original_drivers
            .get(*bdf)
            .ok_or_else(|| anyhow!("rollback missing original driver for {bdf}"))?;
        let original_override = record
            .original_driver_overrides
            .get(*bdf)
            .ok_or_else(|| anyhow!("rollback missing original driver_override for {bdf}"))?;
        let result = (|| {
            let needs_rebind = match ops.current_driver(bdf)?.as_deref() {
                Some("vfio-pci") => {
                    ops.unbind_driver(bdf, "vfio-pci")?;
                    true
                }
                Some(driver) if Some(driver) == original_driver.as_deref() => false,
                Some(driver) => bail!("unexpected PCI driver {driver} while restoring {bdf}"),
                None => original_driver.is_some(),
            };
            // Clear the VFIO override before explicitly re-binding the original
            // driver: an inherited nonmatching override would block that bind.
            ops.clear_driver_override(bdf)?;
            if needs_rebind && let Some(driver) = original_driver {
                ops.bind_driver(bdf, driver)?;
            }
            if ops.current_driver(bdf)? != *original_driver {
                bail!("failed to restore original driver for {bdf}");
            }
            if !original_override.is_empty() {
                ops.set_driver_override(bdf, original_override)?;
            }
            if ops.current_driver_override(bdf)? != *original_override {
                bail!("failed to restore original driver_override for {bdf}");
            }
            Ok(())
        })();
        if let Err(error) = result {
            failures.push(format!("{bdf}: {error:#}"));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        bail!("VFIO rollback incomplete: {}", failures.join("; "));
    }
}

pub(super) fn write_new_private(path: &Path, contents: &str) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("create VFIO lease {}", path.display()))?;
    file.write_all(contents.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

pub(super) fn replace_private(path: &Path, contents: &str) -> Result<()> {
    let temporary = path.with_extension("next");
    write_new_private(&temporary, contents)?;
    fs::rename(&temporary, path).with_context(|| format!("activate VFIO lease {}", path.display()))
}

pub(super) fn sync_directory(path: &Path) -> Result<()> {
    fs::File::open(path)
        .with_context(|| format!("open VFIO lease directory {}", path.display()))?
        .sync_all()
        .with_context(|| format!("sync VFIO lease directory {}", path.display()))
}


//! Durable VFIO lease record encoding and private file-backed lease store.
//!
//! - **Owner:** `rustos-driver-domain-host` owns durable lease state transitions and storage-binding metadata.
//! - **Boundary:** Persisted lease files are checked for exact schema, valid UTF-8 paths, and state-machine legality.
//! - **Lifecycle:** Persisted from prepared through active/quarantined/restored and removed only after verified restore.
//! - **Concurrency:** Exclusive private file creation and atomic replace with directory fsync.
//! - **Failure:** Non-UTF-8 aperture paths, malformed records, or invalid transitions fail closed.
//! - **Forbidden:** No panicking UTF-8 assumptions and no deleting an un-restored active lease.
//! - **Evidence:** `libs/driver-domain-host/src/tests.rs`.

use super::*;

/// Durable recovery record for one whole-IOMMU-group VFIO handoff.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfioLeaseRecord {
    pub state: VfioLeaseState,
    pub domain_id: String,
    pub dvm_guest_cid: u32,
    pub iommu_group: u32,
    pub original_drivers: BTreeMap<String, Option<String>>,
    /// Empty means that the kernel reported no override (`(null)`).
    pub original_driver_overrides: BTreeMap<String, String>,
    pub(super) release_binding: Option<VfioReleaseBinding>,
    pub(super) storage_binding: Option<StorageLeaseBinding>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StorageLeaseBinding {
    controller_bdf: String,
    block_name: String,
    aperture_path: PathBuf,
    generation: u64,
    epoch_identity_sha256: String,
}

impl StorageLeaseBinding {
    pub fn controller_bdf(&self) -> &str {
        &self.controller_bdf
    }

    pub fn block_name(&self) -> &str {
        &self.block_name
    }

    pub fn aperture_path(&self) -> &Path {
        &self.aperture_path
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub fn epoch_identity_sha256(&self) -> &str {
        &self.epoch_identity_sha256
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VfioLeaseState {
    Prepared,
    Active,
}

impl VfioLeaseRecord {
    pub fn bind_storage_handoff(
        &mut self,
        controller_bdf: &str,
        block_name: &str,
        aperture_path: &Path,
        generation: u64,
        epoch_identity_sha256: &str,
    ) -> Result<()> {
        if self.state != VfioLeaseState::Prepared || self.storage_binding.is_some() {
            bail!("VFIO lease storage handoff may be bound exactly once while prepared");
        }
        validate_pci_bdf(controller_bdf, "storage handoff binding")?;
        if !self.original_drivers.contains_key(controller_bdf) {
            bail!("storage handoff controller is outside the complete VFIO lease");
        }
        if block_name.is_empty()
            || block_name.len() > 64
            || !block_name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            bail!("invalid storage handoff block name");
        }
        if generation == 0 || !aperture_path.is_absolute() {
            bail!("invalid storage handoff aperture epoch");
        }
        let epoch_identity_sha256 =
            parse_sha256(epoch_identity_sha256, "storage handoff epoch identity")?;
        let aperture = aperture_path
            .to_str()
            .ok_or_else(|| anyhow!("storage handoff aperture path is not UTF-8"))?;
        if aperture.is_empty()
            || aperture.len() > 4096
            || aperture
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte == b'=')
        {
            bail!("invalid storage handoff aperture path");
        }
        self.storage_binding = Some(StorageLeaseBinding {
            controller_bdf: controller_bdf.to_owned(),
            block_name: block_name.to_owned(),
            aperture_path: aperture_path.to_path_buf(),
            generation,
            epoch_identity_sha256,
        });
        Ok(())
    }

    pub fn storage_handoff(&self) -> Option<&StorageLeaseBinding> {
        self.storage_binding.as_ref()
    }

    pub fn dvm_artifact_manifest_sha256(&self) -> Result<&str> {
        self.release_binding
            .as_ref()
            .map(|binding| binding.dvm_artifact_manifest_sha256.as_str())
            .ok_or_else(|| anyhow!("VFIO lease lacks DVM artifact binding"))
    }

    pub fn device_policy_sha256(&self) -> Result<&str> {
        self.release_binding
            .as_ref()
            .map(|binding| binding.device_policy_sha256.as_str())
            .ok_or_else(|| anyhow!("VFIO lease lacks device-policy binding"))
    }

    pub fn release_manifest_sha256(&self) -> Result<&str> {
        self.release_binding
            .as_ref()
            .map(|binding| binding.release_manifest_sha256.as_str())
            .ok_or_else(|| anyhow!("VFIO lease lacks release-manifest binding"))
    }

    pub fn authorization_valid_at(&self, now_unix: u64) -> Result<()> {
        self.release_binding
            .as_ref()
            .ok_or_else(|| anyhow!("VFIO lease lacks signed release authorization evidence"))?
            .validate_at(now_unix)
    }

    pub(super) fn from_validated_lease(
        lease: &ValidatedLease,
        original_drivers: BTreeMap<String, Option<String>>,
        original_driver_overrides: BTreeMap<String, String>,
        release_binding: Option<VfioReleaseBinding>,
    ) -> Result<Self> {
        let expected = lease.pci_bdfs.iter().cloned().collect::<BTreeSet<_>>();
        if original_drivers.keys().cloned().collect::<BTreeSet<_>>() != expected {
            bail!("VFIO lease original-driver snapshot does not match the validated IOMMU group");
        }
        if original_driver_overrides
            .keys()
            .cloned()
            .collect::<BTreeSet<_>>()
            != expected
        {
            bail!("VFIO lease driver-override snapshot does not match the validated IOMMU group");
        }
        Ok(Self {
            state: VfioLeaseState::Prepared,
            domain_id: lease.domain_id.clone(),
            dvm_guest_cid: lease.dvm_guest_cid,
            iommu_group: lease.iommu_group,
            original_drivers,
            original_driver_overrides,
            release_binding,
            storage_binding: None,
        })
    }

    pub(super) fn to_env(&self) -> Result<String> {
        let state = match self.state {
            VfioLeaseState::Prepared => "prepared",
            VfioLeaseState::Active => "active",
        };
        let drivers = self
            .original_drivers
            .iter()
            .map(|(bdf, driver)| format!("{bdf}@{}", driver.as_deref().unwrap_or("none")))
            .collect::<Vec<_>>()
            .join(",");
        let overrides = self
            .original_driver_overrides
            .iter()
            .map(|(bdf, driver)| {
                format!("{bdf}@{}", if driver.is_empty() { "none" } else { driver })
            })
            .collect::<Vec<_>>()
            .join(",");
        let binding = self.release_binding.as_ref().ok_or_else(|| {
            anyhow!("durable VFIO lease lacks signed release authorization evidence")
        })?;
        let (
            storage_controller,
            storage_block,
            storage_aperture,
            storage_generation,
            storage_epoch_identity_sha256,
        ) = match self.storage_binding.as_ref() {
            Some(storage) => (
                storage.controller_bdf.as_str(),
                storage.block_name.as_str(),
                storage
                    .aperture_path
                    .to_str()
                    .context("validated storage aperture is UTF-8")?,
                storage.generation,
                storage.epoch_identity_sha256.as_str(),
            ),
            None => ("none", "none", "none", 0, "none"),
        };
        Ok(format!(
            "VFIO_LEASE_SCHEMA=5\nLEASE_STATE={state}\nDOMAIN_ID={}\nDVM_GUEST_CID={}\nIOMMU_GROUP={}\nORIGINAL_DRIVERS={drivers}\nORIGINAL_DRIVER_OVERRIDES={overrides}\nRELEASE_MANIFEST_SHA256={}\nDVM_ARTIFACT_MANIFEST_SHA256={}\nDEVICE_POLICY_SHA256={}\nFLEET_POLICY_SHA256={}\nAUTHORIZED_AT_UNIX={}\nAUTHORIZATION_NOT_AFTER_UNIX={}\nSTORAGE_CONTROLLER_BDF={storage_controller}\nSTORAGE_BLOCK_NAME={storage_block}\nSTORAGE_APERTURE={storage_aperture}\nSTORAGE_GENERATION={storage_generation}\nSTORAGE_EPOCH_IDENTITY_SHA256={storage_epoch_identity_sha256}\n",
            self.domain_id,
            self.dvm_guest_cid,
            self.iommu_group,
            binding.release_manifest_sha256,
            binding.dvm_artifact_manifest_sha256,
            binding.device_policy_sha256,
            binding.fleet_policy_sha256,
            binding.authorized_at_unix,
            binding.authorization_not_after_unix,
        ))
    }

    pub(super) fn parse(source: &str, label: &str) -> Result<Self> {
        let values = parse_launch_plan_values(source, label)?;
        const V5_REQUIRED: [&str; 18] = [
            "VFIO_LEASE_SCHEMA",
            "LEASE_STATE",
            "DOMAIN_ID",
            "DVM_GUEST_CID",
            "IOMMU_GROUP",
            "ORIGINAL_DRIVERS",
            "ORIGINAL_DRIVER_OVERRIDES",
            "RELEASE_MANIFEST_SHA256",
            "DVM_ARTIFACT_MANIFEST_SHA256",
            "DEVICE_POLICY_SHA256",
            "FLEET_POLICY_SHA256",
            "AUTHORIZED_AT_UNIX",
            "AUTHORIZATION_NOT_AFTER_UNIX",
            "STORAGE_CONTROLLER_BDF",
            "STORAGE_BLOCK_NAME",
            "STORAGE_APERTURE",
            "STORAGE_GENERATION",
            "STORAGE_EPOCH_IDENTITY_SHA256",
        ];
        let schema = launch_plan_value(&values, "VFIO_LEASE_SCHEMA", label)?;
        let release_binding = match schema {
            "5" if values.len() == V5_REQUIRED.len()
                && !values
                    .keys()
                    .any(|key| !V5_REQUIRED.contains(&key.as_str())) =>
            {
                Some(VfioReleaseBinding::new(
                    launch_plan_value(&values, "RELEASE_MANIFEST_SHA256", label)?,
                    launch_plan_value(&values, "DVM_ARTIFACT_MANIFEST_SHA256", label)?,
                    launch_plan_value(&values, "DEVICE_POLICY_SHA256", label)?,
                    launch_plan_value(&values, "FLEET_POLICY_SHA256", label)?,
                    launch_plan_value(&values, "AUTHORIZED_AT_UNIX", label)?
                        .parse::<u64>()
                        .context("invalid AUTHORIZED_AT_UNIX")?,
                    launch_plan_value(&values, "AUTHORIZATION_NOT_AFTER_UNIX", label)?
                        .parse::<u64>()
                        .context("invalid AUTHORIZATION_NOT_AFTER_UNIX")?,
                )?)
            }
            _ => bail!("unsupported key or schema in {label}"),
        };
        let state = match launch_plan_value(&values, "LEASE_STATE", label)? {
            "prepared" => VfioLeaseState::Prepared,
            "active" => VfioLeaseState::Active,
            _ => bail!("invalid {label} LEASE_STATE"),
        };
        let domain_id = launch_plan_value(&values, "DOMAIN_ID", label)?.to_owned();
        validate_domain_id(&domain_id, label)?;
        let dvm_guest_cid = launch_plan_value(&values, "DVM_GUEST_CID", label)?
            .parse::<u32>()
            .context("invalid DVM_GUEST_CID")?;
        if dvm_guest_cid <= 2 {
            bail!("invalid {label} DVM_GUEST_CID");
        }
        let iommu_group = launch_plan_value(&values, "IOMMU_GROUP", label)?
            .parse::<u32>()
            .context("invalid IOMMU_GROUP")?;
        let mut original_drivers = BTreeMap::new();
        for entry in launch_plan_value(&values, "ORIGINAL_DRIVERS", label)?.split(',') {
            let (bdf, driver) = entry
                .split_once('@')
                .ok_or_else(|| anyhow!("invalid {label} ORIGINAL_DRIVERS entry"))?;
            validate_pci_bdf(bdf, label)?;
            let driver = if driver == "none" {
                None
            } else {
                validate_driver_name(driver, label)?;
                Some(driver.to_owned())
            };
            if original_drivers.insert(bdf.to_owned(), driver).is_some() {
                bail!("duplicate PCI BDF {bdf:?} in {label} ORIGINAL_DRIVERS");
            }
        }
        if original_drivers.is_empty() {
            bail!("empty {label} ORIGINAL_DRIVERS");
        }
        let mut original_driver_overrides = BTreeMap::new();
        for entry in launch_plan_value(&values, "ORIGINAL_DRIVER_OVERRIDES", label)?.split(',') {
            let (bdf, driver) = entry
                .split_once('@')
                .ok_or_else(|| anyhow!("invalid {label} ORIGINAL_DRIVER_OVERRIDES entry"))?;
            validate_pci_bdf(bdf, label)?;
            let driver = if driver == "none" {
                String::new()
            } else {
                validate_driver_name(driver, label)?;
                driver.to_owned()
            };
            if original_driver_overrides
                .insert(bdf.to_owned(), driver)
                .is_some()
            {
                bail!("duplicate PCI BDF {bdf:?} in {label} ORIGINAL_DRIVER_OVERRIDES");
            }
        }
        if original_driver_overrides.is_empty()
            || original_driver_overrides.keys().collect::<BTreeSet<_>>()
                != original_drivers.keys().collect::<BTreeSet<_>>()
        {
            bail!("{label} driver-override snapshot does not match original drivers");
        }
        let mut record = Self {
            state,
            domain_id,
            dvm_guest_cid,
            iommu_group,
            original_drivers,
            original_driver_overrides,
            release_binding,
            storage_binding: None,
        };
        let storage_controller = launch_plan_value(&values, "STORAGE_CONTROLLER_BDF", label)?;
        let storage_block = launch_plan_value(&values, "STORAGE_BLOCK_NAME", label)?;
        let storage_aperture = launch_plan_value(&values, "STORAGE_APERTURE", label)?;
        let storage_generation = launch_plan_value(&values, "STORAGE_GENERATION", label)?
            .parse::<u64>()
            .context("invalid STORAGE_GENERATION")?;
        let storage_epoch_identity =
            launch_plan_value(&values, "STORAGE_EPOCH_IDENTITY_SHA256", label)?;
        match (
            storage_controller,
            storage_block,
            storage_aperture,
            storage_generation,
            storage_epoch_identity,
        ) {
            ("none", "none", "none", 0, "none") => {}
            (controller, block, aperture, generation, epoch_identity) if generation != 0 => {
                let parsed_state = record.state;
                record.state = VfioLeaseState::Prepared;
                record.bind_storage_handoff(
                    controller,
                    block,
                    Path::new(aperture),
                    generation,
                    epoch_identity,
                )?;
                record.state = parsed_state;
            }
            _ => bail!("incomplete storage handoff binding in {label}"),
        }
        Ok(record)
    }
}

/// Persistent root-owned state store. A `prepared` record is intentionally
/// durable before the first sysfs driver mutation, so a crash cannot orphan a
/// device without its original-driver recovery information.
#[derive(Clone, Debug)]
pub struct FileLeaseStore {
    root: std::path::PathBuf,
}

impl FileLeaseStore {
    pub fn new(root: impl Into<std::path::PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn create_prepared(&self, record: &VfioLeaseRecord, now_unix: u64) -> Result<()> {
        if record.state != VfioLeaseState::Prepared {
            bail!("only a prepared VFIO lease can be created");
        }
        record
            .release_binding
            .as_ref()
            .ok_or_else(|| {
                anyhow!("prepared VFIO lease lacks signed release authorization evidence")
            })?
            .validate_at(now_unix)?;
        self.ensure_private_root()?;
        let encoded = record.to_env()?;
        write_new_private(&self.path_for(&record.domain_id)?, &encoded)?;
        sync_directory(&self.root)
    }

    /// Persist the one-time storage binding without changing lease authority.
    /// Callers serialize updates for the physical IOMMU group.
    pub fn update_prepared(&self, record: &VfioLeaseRecord, now_unix: u64) -> Result<()> {
        record.authorization_valid_at(now_unix)?;
        let previous = self.load(&record.domain_id)?;
        let mut expected = record.clone();
        expected.storage_binding = None;
        if record.state != VfioLeaseState::Prepared
            || record.storage_binding.is_none()
            || previous.storage_binding.is_some()
            || previous != expected
        {
            bail!("prepared VFIO update changes identity, authority, or existing binding");
        }
        replace_private(&self.path_for(&record.domain_id)?, &record.to_env()?)?;
        sync_directory(&self.root)
    }

    pub fn mark_active(&self, record: &mut VfioLeaseRecord, now_unix: u64) -> Result<()> {
        if record.state != VfioLeaseState::Prepared {
            bail!("only a prepared VFIO lease can become active");
        }
        record
            .release_binding
            .as_ref()
            .ok_or_else(|| {
                anyhow!("active VFIO lease lacks signed release authorization evidence")
            })?
            .validate_at(now_unix)?;
        self.ensure_private_root()?;
        let path = self.path_for(&record.domain_id)?;
        if !path.is_file() {
            bail!("missing prepared VFIO lease {}", path.display());
        }
        record.state = VfioLeaseState::Active;
        let encoded = match record.to_env() {
            Ok(encoded) => encoded,
            Err(error) => {
                record.state = VfioLeaseState::Prepared;
                return Err(error);
            }
        };
        if let Err(error) = replace_private(&path, &encoded) {
            record.state = VfioLeaseState::Prepared;
            return Err(error);
        }
        sync_directory(&self.root)?;
        Ok(())
    }

    pub fn load(&self, domain_id: &str) -> Result<VfioLeaseRecord> {
        validate_domain_id(domain_id, "VFIO lease lookup")?;
        self.ensure_private_root()?;
        let path = self.path_for(domain_id)?;
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("inspect VFIO lease {}", path.display()))?;
        if !metadata.file_type().is_file() {
            bail!("VFIO lease {} is not a regular file", path.display());
        }
        // SAFETY: `geteuid` is an argument-free POSIX query with no memory hazards.
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
            bail!(
                "VFIO lease {} has unsafe ownership or permissions",
                path.display()
            );
        }
        let source = fs::read_to_string(&path)
            .with_context(|| format!("read VFIO lease {}", path.display()))?;
        VfioLeaseRecord::parse(&source, &path.display().to_string())
    }

    pub fn remove(&self, domain_id: &str) -> Result<()> {
        self.ensure_private_root()?;
        let path = self.path_for(domain_id)?;
        fs::remove_file(&path).with_context(|| format!("remove VFIO lease {}", path.display()))?;
        sync_directory(&self.root)
    }

    fn path_for(&self, domain_id: &str) -> Result<std::path::PathBuf> {
        validate_domain_id(domain_id, "VFIO lease")?;
        Ok(self.root.join(format!("{domain_id}.env")))
    }

    fn ensure_private_root(&self) -> Result<()> {
        fs::create_dir_all(&self.root)
            .with_context(|| format!("create VFIO lease directory {}", self.root.display()))?;
        let metadata = fs::symlink_metadata(&self.root)
            .with_context(|| format!("inspect VFIO lease directory {}", self.root.display()))?;
        if !metadata.file_type().is_dir() {
            bail!("VFIO lease path {} is not a directory", self.root.display());
        }
        // SAFETY: `geteuid` is an argument-free POSIX query with no memory hazards.
        if metadata.uid() != unsafe { libc::geteuid() } {
            bail!(
                "VFIO lease directory {} has an unexpected owner",
                self.root.display()
            );
        }
        fs::set_permissions(&self.root, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("restrict VFIO lease directory {}", self.root.display()))?;
        sync_directory(&self.root)
    }
}

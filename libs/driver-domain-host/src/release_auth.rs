//! Signed VFIO release authorization and validated lease identity types.
//!
//! - **Owner:** `rustos-driver-domain-host` owns binding release authorizations to launch plans, policies, and validity windows.
//! - **Boundary:** Authorization payloads and validity timestamps are validated before VFIO detachment is permitted.
//! - **Lifecycle:** Created from verified release payloads and carried into durable `VfioLeaseRecord` state.
//! - **Concurrency:** Immutable value types.
//! - **Failure:** Expired windows, mismatched digests, or incomplete group sets fail closed.
//! - **Forbidden:** No unbound VFIO release and no bypassing time-window checks.
//! - **Evidence:** `libs/driver-domain-host/src/tests.rs`.

use super::*;

/// Signed release authorization for an irreversible VFIO device handoff.
///
/// A launch plan is only a topology preflight input. Before `hostd acquire
/// --activate` may detach a real device, release engineering must sign this
/// authorization and bind the exact DVM artifact manifest and per-domain
/// transport policy to the complete IOMMU group. The signature is verified by
/// `hostd` with a pinned release keyring; this type keeps that payload strict.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReleaseAuthorization {
    domain_id: String,
    dvm_guest_cid: u32,
    iommu_group: u32,
    assigned_pci_bdfs: BTreeSet<String>,
    dvm_artifact_manifest_sha256: String,
    device_policy_sha256: String,
    fleet_policy_sha256: String,
    not_before_unix: u64,
    not_after_unix: u64,
}

impl ReleaseAuthorization {
    pub fn from_env_file(path: &Path) -> Result<Self> {
        let source = fs::read_to_string(path)
            .with_context(|| format!("read release authorization {}", path.display()))?;
        Self::parse(&source, &path.display().to_string())
    }

    pub fn parse(source: &str, label: &str) -> Result<Self> {
        let values = parse_launch_plan_values(source, label)?;
        const REQUIRED: [&str; 10] = [
            "RELEASE_AUTHORIZATION_SCHEMA",
            "DOMAIN_ID",
            "DVM_GUEST_CID",
            "IOMMU_GROUP",
            "ASSIGNED_PCI_BDFS",
            "DVM_ARTIFACT_MANIFEST_SHA256",
            "DEVICE_POLICY_SHA256",
            "FLEET_POLICY_SHA256",
            "NOT_BEFORE_UNIX",
            "NOT_AFTER_UNIX",
        ];
        if values.len() != REQUIRED.len()
            || values.keys().any(|key| !REQUIRED.contains(&key.as_str()))
        {
            bail!("unsupported key in {label}");
        }
        if launch_plan_value(&values, "RELEASE_AUTHORIZATION_SCHEMA", label)? != "1" {
            bail!("unsupported {label} schema");
        }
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
        let assigned_pci_bdfs = parse_pci_bdf_list(
            launch_plan_value(&values, "ASSIGNED_PCI_BDFS", label)?,
            false,
            label,
        )?;
        let dvm_artifact_manifest_sha256 = parse_sha256(
            launch_plan_value(&values, "DVM_ARTIFACT_MANIFEST_SHA256", label)?,
            label,
        )?;
        let device_policy_sha256 = parse_sha256(
            launch_plan_value(&values, "DEVICE_POLICY_SHA256", label)?,
            label,
        )?;
        let fleet_policy_sha256 = parse_sha256(
            launch_plan_value(&values, "FLEET_POLICY_SHA256", label)?,
            label,
        )?;
        let not_before_unix = launch_plan_value(&values, "NOT_BEFORE_UNIX", label)?
            .parse::<u64>()
            .context("invalid NOT_BEFORE_UNIX")?;
        let not_after_unix = launch_plan_value(&values, "NOT_AFTER_UNIX", label)?
            .parse::<u64>()
            .context("invalid NOT_AFTER_UNIX")?;
        if not_before_unix == 0 || not_after_unix <= not_before_unix {
            bail!("invalid release authorization validity window in {label}");
        }
        Ok(Self {
            domain_id,
            dvm_guest_cid,
            iommu_group,
            assigned_pci_bdfs,
            dvm_artifact_manifest_sha256,
            device_policy_sha256,
            fleet_policy_sha256,
            not_before_unix,
            not_after_unix,
        })
    }

    pub fn validate_for_lease(&self, lease: &ValidatedLease, now_unix: u64) -> Result<()> {
        if self.domain_id != lease.domain_id
            || self.dvm_guest_cid != lease.dvm_guest_cid
            || self.iommu_group != lease.iommu_group
            || self.assigned_pci_bdfs.iter().cloned().collect::<Vec<_>>() != lease.pci_bdfs
        {
            bail!("release authorization does not match the validated launch plan");
        }
        if now_unix < self.not_before_unix || now_unix > self.not_after_unix {
            bail!("release authorization is outside its validity window");
        }
        Ok(())
    }

    pub fn dvm_artifact_manifest_sha256(&self) -> &str {
        &self.dvm_artifact_manifest_sha256
    }

    pub fn device_policy_sha256(&self) -> &str {
        &self.device_policy_sha256
    }

    pub fn fleet_policy_sha256(&self) -> &str {
        &self.fleet_policy_sha256
    }

    pub fn not_after_unix(&self) -> u64 {
        self.not_after_unix
    }

    pub fn into_vfio_release_binding(
        &self,
        release_manifest_sha256: &str,
        authorized_at_unix: u64,
    ) -> Result<VfioReleaseBinding> {
        if authorized_at_unix < self.not_before_unix || authorized_at_unix > self.not_after_unix {
            bail!("VFIO release binding was created outside authorization validity window");
        }
        VfioReleaseBinding::new(
            release_manifest_sha256,
            &self.dvm_artifact_manifest_sha256,
            &self.device_policy_sha256,
            &self.fleet_policy_sha256,
            authorized_at_unix,
            self.not_after_unix,
        )
    }
}

/// Evidence retained with a durable VFIO lease after a release authorization
/// was verified. Every durable record carries this exact immutable evidence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfioReleaseBinding {
    pub(super) release_manifest_sha256: String,
    pub(super) dvm_artifact_manifest_sha256: String,
    pub(super) device_policy_sha256: String,
    pub(super) fleet_policy_sha256: String,
    pub(super) authorized_at_unix: u64,
    pub(super) authorization_not_after_unix: u64,
}

impl VfioReleaseBinding {
    pub fn new(
        release_manifest_sha256: &str,
        dvm_artifact_manifest_sha256: &str,
        device_policy_sha256: &str,
        fleet_policy_sha256: &str,
        authorized_at_unix: u64,
        authorization_not_after_unix: u64,
    ) -> Result<Self> {
        if authorized_at_unix == 0 || authorization_not_after_unix < authorized_at_unix {
            bail!("invalid VFIO release binding validity window");
        }
        Ok(Self {
            release_manifest_sha256: parse_sha256(release_manifest_sha256, "VFIO release binding")?,
            dvm_artifact_manifest_sha256: parse_sha256(
                dvm_artifact_manifest_sha256,
                "VFIO release binding",
            )?,
            device_policy_sha256: parse_sha256(device_policy_sha256, "VFIO release binding")?,
            fleet_policy_sha256: parse_sha256(fleet_policy_sha256, "VFIO release binding")?,
            authorized_at_unix,
            authorization_not_after_unix,
        })
    }

    pub(super) fn validate_at(&self, now_unix: u64) -> Result<()> {
        if now_unix < self.authorized_at_unix || now_unix > self.authorization_not_after_unix {
            bail!("VFIO release authorization is outside its validity window");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedLease {
    pub domain_id: String,
    pub dvm_guest_cid: u32,
    pub iommu_group: u32,
    pub pci_bdfs: Vec<String>,
}


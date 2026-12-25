//! Driver-domain transport policy, physical device policies, and fleet-wide uniqueness policy.
//!
//! - **Owner:** `rustos-driver-domain-host` owns validation of per-domain and fleet-wide device/transport policies.
//! - **Boundary:** Policy env files are untrusted until schema, bounded numeric fields, PCI IDs, and digest checks succeed.
//! - **Lifecycle:** Immutable policy objects constructed during preflight before any device assignment.
//! - **Concurrency:** Pure value types with no shared mutable state.
//! - **Failure:** Unknown transports, out-of-range bounds, or duplicate CID/IOMMU/BDF assignments fail closed.
//! - **Forbidden:** No missing-class map lookups requiring `.expect()` and no generic proxy transports.
//! - **Evidence:** `libs/driver-domain-host/src/tests.rs`.

use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PolicyTransports {
    input: DeviceTransport,
    network: DeviceTransport,
    block: DeviceTransport,
    display: DeviceTransport,
}

impl PolicyTransports {
    fn get(self, class: DeviceClass) -> DeviceTransport {
        match class {
            DeviceClass::Input => self.input,
            DeviceClass::Network => self.network,
            DeviceClass::Block => self.block,
            DeviceClass::Display => self.display,
        }
    }
}

/// Device classes that may be exported by a driver domain.  Adding a class to
/// the policy does not create a data plane: it only names the owner and forces
/// a future transport implementation to be explicit.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum DeviceClass {
    Input,
    Network,
    Block,
    Display,
}

impl DeviceClass {
    pub const fn policy_key(self) -> &'static str {
        match self {
            Self::Input => "INPUT_TRANSPORT",
            Self::Network => "NETWORK_TRANSPORT",
            Self::Block => "BLOCK_TRANSPORT",
            Self::Display => "DISPLAY_TRANSPORT",
        }
    }
}

/// Explicit DVM-to-RustOS transport selection for one device class.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceTransport {
    Disabled,
    /// Fixed RDI3 records in the host-owned input ring plus one MSI-X wake.
    InputRingMsix,
    /// Address-free fixed block request/completion rings plus separate
    /// request/completion MSI-X edges.
    BlockRingMsix,
    /// Read-only RustOS snapshot slots exported by the GUI DVM as DMA-BUFs
    /// and imported as GPU composition sources; explicit fences then hand a
    /// separate three-buffer output pool to DVM-owned atomic DRM/KMS.
    DisplayDmaBufKms,
}

impl DeviceTransport {
    fn parse(value: &str, key: &str, label: &str) -> Result<Self> {
        match value {
            "disabled" => Ok(Self::Disabled),
            "input-ring-msix" if key == DeviceClass::Input.policy_key() => Ok(Self::InputRingMsix),
            "block-ring-msix" if key == DeviceClass::Block.policy_key() => Ok(Self::BlockRingMsix),
            "display-dmabuf-kms" if key == DeviceClass::Display.policy_key() => {
                Ok(Self::DisplayDmaBufKms)
            }
            _ => bail!("unsupported {label} {key} transport {value:?}"),
        }
    }
}

/// Immutable L0 policy that joins a validated launch plan to exactly one
/// transport per class.  It deliberately rejects a generic "proxy" value:
/// NIC, block, and display need distinct bounded protocols rather than an
/// accidental extension of the input relay.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DriverDomainPolicy {
    pub domain_id: String,
    qemu_sha256: String,
    transports: PolicyTransports,
    physical_display: Option<PhysicalDisplayPolicy>,
    physical_storage: Option<PhysicalStoragePolicy>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PhysicalStoragePolicy {
    driver: String,
    pci_vendor: u16,
    pci_device: u16,
    epoch_verifying_key_sha256: String,
    handoff_timeout_ms: u64,
    reset_timeout_ms: u64,
}

impl PhysicalStoragePolicy {
    pub fn driver(&self) -> &str {
        &self.driver
    }

    pub const fn pci_vendor(&self) -> u16 {
        self.pci_vendor
    }

    pub const fn pci_device(&self) -> u16 {
        self.pci_device
    }

    pub fn epoch_verifying_key_sha256(&self) -> &str {
        &self.epoch_verifying_key_sha256
    }

    pub const fn handoff_timeout_ms(&self) -> u64 {
        self.handoff_timeout_ms
    }

    pub const fn reset_timeout_ms(&self) -> u64 {
        self.reset_timeout_ms
    }

    pub fn validate_evidence(
        &self,
        evidence: &DvmBlockEvidence,
        expected_generation: u64,
        expected_block_name: &str,
    ) -> Result<()> {
        if evidence.generation != expected_generation
            || evidence.driver != self.driver
            || evidence.pci_vendor != self.pci_vendor
            || evidence.pci_device != self.pci_device
            || evidence.block_name != expected_block_name
        {
            bail!("DVM block evidence does not match the signed controller and handoff epoch");
        }
        // The consumer derives a byte capacity (512-byte sectors) from the
        // DVM-reported sector count; an overflowing product is a fabricated
        // geometry.
        if evidence.capacity_sectors == 0
            || evidence.capacity_sectors.checked_mul(512).is_none()
            || evidence.logical_block_size < 512
            || !evidence.logical_block_size.is_power_of_two()
            || !evidence.logical_block_size.is_multiple_of(512)
            || evidence.physical_block_size < evidence.logical_block_size
            || !evidence
                .physical_block_size
                .is_multiple_of(evidence.logical_block_size)
            || evidence.features & !DVM_BLOCK_KNOWN_FEATURES != 0
            || evidence.features & DVM_BLOCK_REQUIRED_FEATURES != DVM_BLOCK_REQUIRED_FEATURES
        {
            bail!("DVM block evidence violates the block transport geometry contract");
        }
        Ok(())
    }
}

/// Signed admission and runtime-evidence thresholds for the enabled physical
/// AMD display-DVM topology.  These values live in the device policy rather
/// than CLI flags so an operator cannot weaken the release gate after signing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PhysicalDisplayPolicy {
    driver: String,
    pci_vendor: u16,
    pci_device: u16,
    min_frame_hz_milli: u64,
    max_pageflip_latency_us: u64,
    max_atomic_commit_us: u64,
    max_sample_age_ms: u64,
    required_consecutive_samples: u32,
}

impl PhysicalDisplayPolicy {
    pub fn driver(&self) -> &str {
        &self.driver
    }

    pub fn pci_vendor(&self) -> u16 {
        self.pci_vendor
    }

    pub fn pci_device(&self) -> u16 {
        self.pci_device
    }

    pub fn required_consecutive_samples(&self) -> u32 {
        self.required_consecutive_samples
    }

    pub fn validate_evidence(&self, evidence: &DvmDisplayEvidence) -> Result<()> {
        if evidence.driver != self.driver
            || evidence.pci_vendor != self.pci_vendor
            || evidence.pci_device != self.pci_device
        {
            bail!(
                "DVM display evidence identity {} {:04x}:{:04x} does not match signed policy {} {:04x}:{:04x}",
                evidence.driver,
                evidence.pci_vendor,
                evidence.pci_device,
                self.driver,
                self.pci_vendor,
                self.pci_device
            );
        }
        if evidence.source_path != "dmabuf"
            || !evidence.zero_copy
            || !evidence.gpu_composition
            || !evidence.explicit_fence
            || !evidence.atomic_kms_scanout
            || evidence.scanout_buffers != 3
            || evidence.staged_damage_copy
            || evidence.cpu_copy_us_avg != 0
        {
            bail!(
                "DVM display evidence does not prove DMA-BUF GPU composition and atomic KMS scanout"
            );
        }
        if evidence.connector_id == 0 || evidence.mode_width == 0 || evidence.mode_height == 0 {
            bail!("DVM display evidence omitted the active physical mode");
        }
        if evidence.sample_age_ms > self.max_sample_age_ms {
            bail!(
                "DVM display evidence is stale age_ms={} max={}",
                evidence.sample_age_ms,
                self.max_sample_age_ms
            );
        }
        if evidence.window_ns < 500_000_000 || evidence.window_ns > 2_500_000_000 {
            bail!(
                "DVM display evidence window is outside the bounded sampling contract: {}ns",
                evidence.window_ns
            );
        }
        let computed_frame_hz_milli = evidence
            .pageflip_completions
            .checked_mul(1_000_000_000_000)
            .ok_or_else(|| anyhow!("DVM display evidence frame-rate calculation overflow"))?
            / evidence.window_ns;
        if computed_frame_hz_milli != evidence.frame_hz_milli {
            bail!(
                "DVM display evidence frame rate is inconsistent reported={} computed={}",
                evidence.frame_hz_milli,
                computed_frame_hz_milli
            );
        }
        if evidence.frame_hz_milli < self.min_frame_hz_milli {
            bail!(
                "DVM physical page-flip rate {}mHz is below signed minimum {}mHz",
                evidence.frame_hz_milli,
                self.min_frame_hz_milli
            );
        }
        if evidence.pageflip_latency_us_avg > self.max_pageflip_latency_us
            || evidence.pageflip_latency_us_max > self.max_pageflip_latency_us
            || evidence.pageflip_latency_us_avg == 0
            || evidence.pageflip_latency_us_max < evidence.pageflip_latency_us_avg
        {
            bail!(
                "DVM physical page-flip latency avg={}us max={}us exceeds signed maximum {}us",
                evidence.pageflip_latency_us_avg,
                evidence.pageflip_latency_us_max,
                self.max_pageflip_latency_us
            );
        }
        if evidence.atomic_commit_us_avg == 0
            || evidence.atomic_commit_us_avg > self.max_atomic_commit_us
        {
            bail!(
                "DVM atomic commit latency {}us exceeds signed maximum {}us",
                evidence.atomic_commit_us_avg,
                self.max_atomic_commit_us
            );
        }
        Ok(())
    }
}

impl DriverDomainPolicy {
    pub fn from_env_file(path: &Path) -> Result<Self> {
        let source = fs::read_to_string(path)
            .with_context(|| format!("read driver-domain policy {}", path.display()))?;
        Self::parse(&source, &path.display().to_string())
    }

    pub fn parse(source: &str, label: &str) -> Result<Self> {
        let values = parse_launch_plan_values(source, label)?;
        const REQUIRED_V2: [&str; 7] = [
            "DRIVER_DOMAIN_POLICY_SCHEMA",
            "DOMAIN_ID",
            "QEMU_SHA256",
            "INPUT_TRANSPORT",
            "NETWORK_TRANSPORT",
            "BLOCK_TRANSPORT",
            "DISPLAY_TRANSPORT",
        ];
        const REQUIRED_V3: [&str; 15] = [
            "DRIVER_DOMAIN_POLICY_SCHEMA",
            "DOMAIN_ID",
            "QEMU_SHA256",
            "INPUT_TRANSPORT",
            "NETWORK_TRANSPORT",
            "BLOCK_TRANSPORT",
            "DISPLAY_TRANSPORT",
            "DISPLAY_DRIVER",
            "DISPLAY_PCI_VENDOR",
            "DISPLAY_PCI_DEVICE",
            "DISPLAY_MIN_FRAME_HZ_MILLI",
            "DISPLAY_MAX_PAGEFLIP_LATENCY_US",
            "DISPLAY_MAX_ATOMIC_COMMIT_US",
            "DISPLAY_MAX_SAMPLE_AGE_MS",
            "DISPLAY_REQUIRED_CONSECUTIVE_SAMPLES",
        ];
        const REQUIRED_V4: [&str; 16] = [
            "DRIVER_DOMAIN_POLICY_SCHEMA",
            "DOMAIN_ID",
            "QEMU_SHA256",
            "INPUT_TRANSPORT",
            "NETWORK_TRANSPORT",
            "BLOCK_TRANSPORT",
            "DISPLAY_TRANSPORT",
            "STORAGE_DRIVER",
            "STORAGE_PCI_VENDOR",
            "STORAGE_PCI_DEVICE",
            "STORAGE_EPOCH_VERIFYING_KEY_SHA256",
            "STORAGE_REQUIRED_FEATURES",
            "STORAGE_QUEUE_DEPTH",
            "STORAGE_DATA_SLOT_BYTES",
            "STORAGE_HANDOFF_TIMEOUT_MS",
            "STORAGE_RESET_TIMEOUT_MS",
        ];
        let schema = launch_plan_value(&values, "DRIVER_DOMAIN_POLICY_SCHEMA", label)?;
        let required = match schema {
            "2" => &REQUIRED_V2[..],
            "3" => &REQUIRED_V3[..],
            "4" => &REQUIRED_V4[..],
            _ => bail!("unsupported {label} schema"),
        };
        if values.len() != required.len()
            || values.keys().any(|key| !required.contains(&key.as_str()))
        {
            bail!("unsupported key in {label}");
        }
        let domain_id = launch_plan_value(&values, "DOMAIN_ID", label)?.to_owned();
        validate_domain_id(&domain_id, label)?;
        let qemu_sha256 = parse_sha256(launch_plan_value(&values, "QEMU_SHA256", label)?, label)?;
        let parse_class = |class: DeviceClass| -> Result<DeviceTransport> {
            let key = class.policy_key();
            DeviceTransport::parse(launch_plan_value(&values, key, label)?, key, label)
        };
        let transports = PolicyTransports {
            input: parse_class(DeviceClass::Input)?,
            network: parse_class(DeviceClass::Network)?,
            block: parse_class(DeviceClass::Block)?,
            display: parse_class(DeviceClass::Display)?,
        };
        if schema != "4" && transports.block != DeviceTransport::Disabled {
            bail!("{label} block transport requires the physical storage schema");
        }
        let physical_display = if schema == "3" {
            if transports.display != DeviceTransport::DisplayDmaBufKms
                || transports.network != DeviceTransport::Disabled
                || transports.block != DeviceTransport::Disabled
            {
                bail!("{label} schema 3 is reserved for the physical display-only DVM");
            }
            let driver = launch_plan_value(&values, "DISPLAY_DRIVER", label)?.to_owned();
            if driver != "amdgpu" {
                bail!("{label} physical display driver must be amdgpu");
            }
            let pci_vendor = parse_pci_id(
                launch_plan_value(&values, "DISPLAY_PCI_VENDOR", label)?,
                "DISPLAY_PCI_VENDOR",
                label,
            )?;
            let pci_device = parse_pci_id(
                launch_plan_value(&values, "DISPLAY_PCI_DEVICE", label)?,
                "DISPLAY_PCI_DEVICE",
                label,
            )?;
            if pci_vendor != 0x1002 {
                bail!("{label} physical display vendor must be AMD 1002");
            }
            let min_frame_hz_milli =
                parse_bounded_policy_u64(&values, "DISPLAY_MIN_FRAME_HZ_MILLI", 1, 240_000, label)?;
            let max_pageflip_latency_us = parse_bounded_policy_u64(
                &values,
                "DISPLAY_MAX_PAGEFLIP_LATENCY_US",
                1,
                1_000_000,
                label,
            )?;
            let max_atomic_commit_us = parse_bounded_policy_u64(
                &values,
                "DISPLAY_MAX_ATOMIC_COMMIT_US",
                1,
                1_000_000,
                label,
            )?;
            let max_sample_age_ms =
                parse_bounded_policy_u64(&values, "DISPLAY_MAX_SAMPLE_AGE_MS", 1, 10_000, label)?;
            let required_consecutive_samples = u32::try_from(parse_bounded_policy_u64(
                &values,
                "DISPLAY_REQUIRED_CONSECUTIVE_SAMPLES",
                2,
                30,
                label,
            )?)
            .context("bounded display sample count fits u32")?;
            Some(PhysicalDisplayPolicy {
                driver,
                pci_vendor,
                pci_device,
                min_frame_hz_milli,
                max_pageflip_latency_us,
                max_atomic_commit_us,
                max_sample_age_ms,
                required_consecutive_samples,
            })
        } else {
            None
        };
        let physical_storage = if schema == "4" {
            if transports.block != DeviceTransport::BlockRingMsix
                || transports.input != DeviceTransport::Disabled
                || transports.network != DeviceTransport::Disabled
                || transports.display != DeviceTransport::Disabled
            {
                bail!("{label} schema 4 is reserved for the physical storage-only DVM");
            }
            let driver = launch_plan_value(&values, "STORAGE_DRIVER", label)?.to_owned();
            if !matches!(driver.as_str(), "nvme" | "ahci") {
                bail!("{label} storage driver must be nvme or ahci");
            }
            let pci_vendor = parse_pci_id(
                launch_plan_value(&values, "STORAGE_PCI_VENDOR", label)?,
                "STORAGE_PCI_VENDOR",
                label,
            )?;
            let pci_device = parse_pci_id(
                launch_plan_value(&values, "STORAGE_PCI_DEVICE", label)?,
                "STORAGE_PCI_DEVICE",
                label,
            )?;
            let epoch_verifying_key_sha256 = parse_sha256(
                launch_plan_value(&values, "STORAGE_EPOCH_VERIFYING_KEY_SHA256", label)?,
                label,
            )?;
            if launch_plan_value(&values, "STORAGE_REQUIRED_FEATURES", label)? != "flush" {
                bail!("{label} storage transport must require flush");
            }
            let queue_depth = parse_bounded_policy_u64(
                &values,
                "STORAGE_QUEUE_DEPTH",
                1,
                u32::MAX as u64,
                label,
            )?;
            if queue_depth != u64::from(DVM_BLOCK_QUEUE_DEPTH) {
                bail!("{label} storage queue depth does not match the block ABI");
            }
            let data_slot_bytes = parse_bounded_policy_u64(
                &values,
                "STORAGE_DATA_SLOT_BYTES",
                512,
                u32::MAX as u64,
                label,
            )?;
            if data_slot_bytes != u64::from(DVM_BLOCK_DATA_SLOT_BYTES) {
                bail!("{label} storage data slot size does not match the block ABI");
            }
            let handoff_timeout_ms = parse_bounded_policy_u64(
                &values,
                "STORAGE_HANDOFF_TIMEOUT_MS",
                100,
                30_000,
                label,
            )?;
            let reset_timeout_ms =
                parse_bounded_policy_u64(&values, "STORAGE_RESET_TIMEOUT_MS", 100, 30_000, label)?;
            Some(PhysicalStoragePolicy {
                driver,
                pci_vendor,
                pci_device,
                epoch_verifying_key_sha256,
                handoff_timeout_ms,
                reset_timeout_ms,
            })
        } else {
            None
        };
        Ok(Self {
            domain_id,
            qemu_sha256,
            transports,
            physical_display,
            physical_storage,
        })
    }

    pub fn validate_for_lease(&self, lease: &ValidatedLease) -> Result<()> {
        if self.domain_id != lease.domain_id {
            bail!(
                "driver-domain policy domain={} does not match launch plan domain={}",
                self.domain_id,
                lease.domain_id
            );
        }
        Ok(())
    }

    pub fn transport_for(&self, class: DeviceClass) -> DeviceTransport {
        self.transports.get(class)
    }

    pub fn physical_storage(&self) -> Option<&PhysicalStoragePolicy> {
        self.physical_storage.as_ref()
    }

    pub fn qemu_sha256(&self) -> &str {
        &self.qemu_sha256
    }

    pub fn physical_display(&self) -> Option<&PhysicalDisplayPolicy> {
        self.physical_display.as_ref()
    }
}

pub(super) fn parse_pci_id(value: &str, key: &str, label: &str) -> Result<u16> {
    if value.len() != 4 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("invalid {label} {key}");
    }
    u16::from_str_radix(value, 16).with_context(|| format!("invalid {label} {key}"))
}

pub(super) fn parse_bounded_policy_u64(
    values: &BTreeMap<String, String>,
    key: &str,
    minimum: u64,
    maximum: u64,
    label: &str,
) -> Result<u64> {
    let value = launch_plan_value(values, key, label)?
        .parse::<u64>()
        .with_context(|| format!("invalid {label} {key}"))?;
    if !(minimum..=maximum).contains(&value) {
        bail!("{label} {key} is outside {minimum}..={maximum}");
    }
    Ok(value)
}

/// Immutable inventory of every hardware-backed driver domain permitted on
/// one L0 host.  Individual launch plans are useful for local preflight, but
/// cannot by themselves prove that a second plan does not reuse a CID, an
/// IOMMU group, or one PCI function.  A signed release binds this complete
/// fleet policy before any member may receive VFIO ownership.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DriverDomainFleetPolicy {
    members: BTreeMap<String, DriverDomainFleetMember>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct DriverDomainFleetMember {
    dvm_guest_cid: u32,
    iommu_group: u32,
    pci_bdfs: BTreeSet<String>,
}

impl DriverDomainFleetPolicy {
    pub fn from_env_file(path: &Path) -> Result<Self> {
        let source = fs::read_to_string(path)
            .with_context(|| format!("read driver-domain fleet policy {}", path.display()))?;
        Self::parse(&source, &path.display().to_string())
    }

    /// The compact member encoding is deliberately not a generic nested
    /// language: `domain@cid@iommu-group@bdf+bdf;...`.  The release signature
    /// covers its exact bytes, while this parser makes every identity explicit
    /// before a member can be activated.
    pub fn parse(source: &str, label: &str) -> Result<Self> {
        let values = parse_launch_plan_values(source, label)?;
        const REQUIRED: [&str; 2] = ["DRIVER_DOMAIN_FLEET_POLICY_SCHEMA", "FLEET_MEMBERS"];
        if values.len() != REQUIRED.len()
            || values.keys().any(|key| !REQUIRED.contains(&key.as_str()))
        {
            bail!("unsupported key in {label}");
        }
        if launch_plan_value(&values, "DRIVER_DOMAIN_FLEET_POLICY_SCHEMA", label)? != "1" {
            bail!("unsupported {label} schema");
        }

        let mut members = BTreeMap::new();
        let mut cids = BTreeSet::new();
        let mut groups = BTreeSet::new();
        let mut bdfs = BTreeSet::new();
        let raw_members = launch_plan_value(&values, "FLEET_MEMBERS", label)?;
        for raw_member in raw_members.split(';') {
            let fields = raw_member.split('@').collect::<Vec<_>>();
            if fields.len() != 4 {
                bail!("invalid {label} FLEET_MEMBERS entry");
            }
            let domain_id = fields[0];
            validate_domain_id(domain_id, label)?;
            let dvm_guest_cid = fields[1]
                .parse::<u32>()
                .context("invalid FLEET_MEMBERS DVM guest CID")?;
            if dvm_guest_cid <= 2 {
                bail!("invalid {label} FLEET_MEMBERS DVM guest CID");
            }
            let iommu_group = fields[2]
                .parse::<u32>()
                .context("invalid FLEET_MEMBERS IOMMU group")?;
            let pci_bdfs = parse_fleet_member_pci_bdfs(fields[3], label)?;
            if !cids.insert(dvm_guest_cid) {
                bail!("duplicate DVM guest CID {dvm_guest_cid} in {label}");
            }
            if !groups.insert(iommu_group) {
                bail!("duplicate IOMMU group {iommu_group} in {label}");
            }
            for bdf in &pci_bdfs {
                if !bdfs.insert(bdf.clone()) {
                    bail!("duplicate PCI BDF {bdf:?} in {label}");
                }
            }
            if members
                .insert(
                    domain_id.to_owned(),
                    DriverDomainFleetMember {
                        dvm_guest_cid,
                        iommu_group,
                        pci_bdfs,
                    },
                )
                .is_some()
            {
                bail!("duplicate driver domain {domain_id:?} in {label}");
            }
        }
        if members.is_empty() {
            bail!("empty {label} FLEET_MEMBERS");
        }
        Ok(Self { members })
    }

    /// Validates that a preflighted plan is exactly one fleet member.  This is
    /// intentionally equality rather than subset matching: a plan cannot add
    /// a function to a member or silently split an IOMMU group.
    pub fn validate_for_lease(&self, lease: &ValidatedLease) -> Result<()> {
        let member = self.members.get(&lease.domain_id).ok_or_else(|| {
            anyhow!(
                "driver domain {} is absent from fleet policy",
                lease.domain_id
            )
        })?;
        if member.dvm_guest_cid != lease.dvm_guest_cid
            || member.iommu_group != lease.iommu_group
            || member.pci_bdfs != lease.pci_bdfs.iter().cloned().collect::<BTreeSet<_>>()
        {
            bail!(
                "fleet policy member {} does not exactly match the validated launch plan",
                lease.domain_id
            );
        }
        Ok(())
    }
}

